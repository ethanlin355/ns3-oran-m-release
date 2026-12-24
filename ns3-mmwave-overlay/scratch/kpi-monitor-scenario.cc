/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * KPI monitor scenario for ns3-mmWave v8.0 (ns-3.42) + O-RAN Near-RT RIC.
 *
 * NSA topology: 1 LTE anchor eNB + 1 mmWave gNB (28 GHz, 100 MHz,
 * numerology 2 => 139 RBs), 6 McUEs sweeping from near-cell to cell edge
 * with DL UDP traffic. Per-UE KPIs are collected from the mmWave DL PHY:
 *
 *   RSRP  : mean DL signal PSD per RE (power chunk processor) * SCS, dBm
 *           (SSB/CSI-RS-equivalent; mmWave PHY has no native RS measurement)
 *   SINR  : mean DL SINR (SINR chunk processor), dB
 *   RSRQ  : N_RB * RSRP / RSSI, RSSI from signal+interference PSD, dB
 *   CQI   : MmWaveAmc::CreateCqiFeedbackWbTdma on the mean SINR spectrum
 *           (same mapping the UE PHY uses for wideband CQI feedback)
 *   BW    : MmWavePhyMacCommon carrier bandwidth, MHz
 *
 * KPIs are reported to the Near-RT RIC over E2 (E2AP R003 v03.00 / E2SM-KPM v3 + E2SM-RC,
 * Report Style 5) via the oran-interface contrib module (libe2node), and
 * also written to a local CSV for offline sanity checking.
 *
 * The E2 node connects and waits for the KPI monitor xApp subscription
 * before the simulation clock starts, so no indications are missed while
 * ns-3 runs faster than real time.
 */
#include "ns3/applications-module.h"
#include "ns3/buildings-helper.h"
#include "ns3/buildings-module.h"
#include "ns3/command-line.h"
#include "ns3/config-store-module.h"
#include "ns3/epc-helper.h"
#include "ns3/internet-module.h"
#include "ns3/mmwave-amc.h"
#include "ns3/mmwave-chunk-processor.h"
#include "ns3/mmwave-helper.h"
#include "ns3/mmwave-point-to-point-epc-helper.h"
#include "ns3/mobility-module.h"
#include "ns3/e2node.h"
#include "ns3/point-to-point-helper.h"
#include "ns3/spectrum-value.h"

#include <cmath>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <vector>

using namespace ns3;
using namespace mmwave;

NS_LOG_COMPONENT_DEFINE("KpiMonitorScenario");

struct UeKpi
{
    uint64_t imsi{0};
    Ptr<MmWaveUePhy> phy;
    // Latest duration-weighted average spectra from chunk processors.
    Ptr<SpectrumValue> avgSignalPsd; // W/Hz per band
    Ptr<SpectrumValue> avgSinr;      // linear per band
    bool hasData{false};
};

static std::map<uint64_t, UeKpi> g_ueKpis;
static std::unique_ptr<e2node::E2Node> g_e2Node;
static std::vector<Ptr<MmWaveEnbPhy>> g_gnbPhys;
static std::ofstream g_csv;
static double g_bandwidthMHz = 100.0;
static uint32_t g_numRb = 139;
static double g_scsHz = 60000.0; // numerology 2

static void
PowerChunkCallback(uint64_t imsi, const SpectrumValue& avgPsd)
{
    auto& kpi = g_ueKpis[imsi];
    kpi.avgSignalPsd = Create<SpectrumValue>(avgPsd);
    kpi.hasData = true;
}

static void
SinrChunkCallback(uint64_t imsi, const SpectrumValue& avgSinr)
{
    auto& kpi = g_ueKpis[imsi];
    kpi.avgSinr = Create<SpectrumValue>(avgSinr);
}

static double
MeanActiveBands(const SpectrumValue& v)
{
    double sum = 0.0;
    uint32_t n = 0;
    for (auto it = v.ConstValuesBegin(); it != v.ConstValuesEnd(); ++it)
    {
        if (*it > 0.0)
        {
            sum += *it;
            ++n;
        }
    }
    return n ? sum / n : 0.0;
}

static std::vector<e2node::UeKpiReport>
BuildUeReports()
{
    std::vector<e2node::UeKpiReport> reports;
    for (auto& [imsi, kpi] : g_ueKpis)
    {
        if (!kpi.hasData || !kpi.avgSignalPsd || !kpi.avgSinr)
        {
            continue;
        }
        double meanPsd = MeanActiveBands(*kpi.avgSignalPsd); // W/Hz
        double meanSinrLin = MeanActiveBands(*kpi.avgSinr);
        if (meanPsd <= 0.0 || meanSinrLin <= 0.0)
        {
            continue;
        }
        double rsrpDbm = 10.0 * std::log10(meanPsd * g_scsHz) + 30.0;
        double sinrDb = 10.0 * std::log10(meanSinrLin);
        // RSSI over the carrier: (signal + interference+noise) PSD summed
        // over RBs. interfPsd = signalPsd / SINR (per band, flat approx).
        double interfPsd = meanPsd / meanSinrLin;
        double rssiW = (meanPsd + interfPsd) * g_numRb * 12.0 * g_scsHz;
        double rsrpW = meanPsd * g_scsHz;
        double rsrqDb = 10.0 * std::log10(g_numRb * rsrpW / rssiW);

        uint8_t mcs = 0;
        Ptr<MmWaveAmc> amc = CreateObject<MmWaveAmc>(kpi.phy->GetConfigurationParameters());
        uint8_t cqi = amc->CreateCqiFeedbackWbTdma(*kpi.avgSinr, mcs);

        e2node::UeKpiReport report;
        report.ueId = static_cast<int>(imsi);
        report.values["L1M.SS-RSRP.UEID"] = rsrpDbm;
        report.values["L1M.SS-RSRQ.UEID"] = rsrqDb;
        report.values["L1M.SS-SINR.UEID"] = sinrDb;
        report.values["CARR.WBCQI.UEID"] = static_cast<double>(cqi);
        report.values["RRU.BandwidthDl.UEID"] = g_bandwidthMHz;
        reports.push_back(report);

        Vector pos = kpi.phy->GetDevice()->GetNode()->GetObject<MobilityModel>()->GetPosition();
        g_csv << Simulator::Now().GetSeconds() << "," << imsi << "," << pos.x << "," << pos.y
              << "," << rsrpDbm << "," << rsrqDb << "," << sinrDb << "," << (int)cqi << ","
              << (int)mcs << "," << g_bandwidthMHz << "\n";
        g_csv.flush();
        NS_LOG_UNCOND("t=" << Simulator::Now().GetSeconds() << " UE " << imsi << " x=" << pos.x
                           << " RSRP=" << rsrpDbm << " dBm RSRQ=" << rsrqDb << " dB SINR=" << sinrDb
                           << " dB CQI=" << (int)cqi << " BW=" << g_bandwidthMHz << " MHz");
    }
    return reports;
}

static void
ReportKpis(double periodSeconds)
{
    if (g_e2Node)
    {
        g_e2Node->Poll(200); // receive RC control before reporting
    }
    if (g_e2Node && g_e2Node->subscriptionActive())
    {
        auto reports = BuildUeReports();
        if (!reports.empty())
        {
            g_e2Node->SendKpmIndication(reports);
        }
        g_e2Node->Poll(0);
    }
    else
    {
        BuildUeReports(); // offline CSV / console only
        if (g_e2Node)
        {
            g_e2Node->Poll(0);
        }
    }
    Simulator::Schedule(Seconds(periodSeconds), &ReportKpis, periodSeconds);
}

int
main(int argc, char* argv[])
{
    uint32_t numUes = 1;
    uint32_t numGnbs = 1;
    double gnbSpacing = 200.0;
    double ueDistance = 60.0;
    bool movingUes = false;
    double simTime = 15.0;
    double reportPeriod = 1.0;
    std::string ricIp = "10.0.2.10";
    uint16_t ricPort = 36421;
    std::string localIp = "10.0.2.1";
    bool enableE2 = true;
    uint32_t gnbId = 0x19b;
    std::string csvFile = "kpi-scenario.csv";

    CommandLine cmd(__FILE__);
    cmd.AddValue("numUes", "Number of McUEs", numUes);
    cmd.AddValue("numGnbs", "Number of mmWave gNBs (Scenario Zero: 4)", numGnbs);
    cmd.AddValue("gnbSpacing", "gNB grid spacing (m)", gnbSpacing);
    cmd.AddValue("ueDistance", "UE distance from gNB (m)", ueDistance);
    cmd.AddValue("movingUes", "UEs sweep near-to-edge instead of static", movingUes);
    cmd.AddValue("simTime", "Simulation time (s)", simTime);
    cmd.AddValue("reportPeriod", "KPM reporting period (sim s)", reportPeriod);
    cmd.AddValue("ricIp", "Near-RT RIC E2 termination IP", ricIp);
    cmd.AddValue("ricPort", "Near-RT RIC E2 termination SCTP port", ricPort);
    cmd.AddValue("localIp", "Local IP to bind E2 SCTP socket", localIp);
    cmd.AddValue("enableE2", "Connect to RIC over E2", enableE2);
    cmd.AddValue("gnbId", "gNB ID advertised in E2 Setup", gnbId);
    cmd.AddValue("csvFile", "Local KPI CSV output", csvFile);
    cmd.Parse(argc, argv);

    Config::SetDefault("ns3::MmWavePhyMacCommon::Bandwidth", DoubleValue(100e6));
    Config::SetDefault("ns3::MmWavePhyMacCommon::CenterFreq", DoubleValue(28e9));
    Config::SetDefault("ns3::ThreeGppChannelModel::UpdatePeriod", TimeValue(MilliSeconds(100)));
    Config::SetDefault("ns3::MmWaveHelper::UseIdealRrc", BooleanValue(true));

    Ptr<MmWaveHelper> mmwaveHelper = CreateObject<MmWaveHelper>();
    mmwaveHelper->SetPathlossModelType("ns3::ThreeGppUmiStreetCanyonPropagationLossModel");
    mmwaveHelper->SetChannelConditionModelType("ns3::BuildingsChannelConditionModel");
    mmwaveHelper->SetUePhasedArrayModelAttribute("NumColumns", UintegerValue(4));
    mmwaveHelper->SetUePhasedArrayModelAttribute("NumRows", UintegerValue(4));
    mmwaveHelper->SetEnbPhasedArrayModelAttribute("NumColumns", UintegerValue(8));
    mmwaveHelper->SetEnbPhasedArrayModelAttribute("NumRows", UintegerValue(8));
    Ptr<MmWavePointToPointEpcHelper> epcHelper = CreateObject<MmWavePointToPointEpcHelper>();
    mmwaveHelper->SetEpcHelper(epcHelper);
    mmwaveHelper->SetHarqEnabled(true);
    mmwaveHelper->Initialize();

    Ptr<Node> pgw = epcHelper->GetPgwNode();
    NodeContainer remoteHostContainer;
    remoteHostContainer.Create(1);
    Ptr<Node> remoteHost = remoteHostContainer.Get(0);
    InternetStackHelper internet;
    internet.Install(remoteHostContainer);
    PointToPointHelper p2ph;
    p2ph.SetDeviceAttribute("DataRate", DataRateValue(DataRate("100Gb/s")));
    p2ph.SetDeviceAttribute("Mtu", UintegerValue(1500));
    p2ph.SetChannelAttribute("Delay", TimeValue(Seconds(0.000)));
    NetDeviceContainer internetDevices = p2ph.Install(pgw, remoteHost);
    Ipv4AddressHelper ipv4h;
    ipv4h.SetBase("1.0.0.0", "255.0.0.0");
    Ipv4InterfaceContainer internetIpIfaces = ipv4h.Assign(internetDevices);
    Ipv4Address remoteHostAddr = internetIpIfaces.GetAddress(1);
    Ipv4StaticRoutingHelper ipv4RoutingHelper;
    Ptr<Ipv4StaticRouting> remoteHostStaticRouting =
        ipv4RoutingHelper.GetStaticRouting(remoteHost->GetObject<Ipv4>());
    remoteHostStaticRouting->AddNetworkRouteTo(Ipv4Address("7.0.0.0"), Ipv4Mask("255.0.0.0"), 1);

    NodeContainer lteEnbNodes;
    lteEnbNodes.Create(1);
    NodeContainer mmWaveEnbNodes;
    mmWaveEnbNodes.Create(numGnbs);
    NodeContainer ueNodes;
    ueNodes.Create(numUes);

    // Mobility: gNB/LTE anchor at origin (10 m), UEs sweep outward.
    Ptr<ListPositionAllocator> enbPositionAlloc = CreateObject<ListPositionAllocator>();
    enbPositionAlloc->Add(Vector(0.0, 0.0, 10.0));
    MobilityHelper enbMobility;
    enbMobility.SetMobilityModel("ns3::ConstantPositionMobilityModel");
    enbMobility.SetPositionAllocator(enbPositionAlloc);
    enbMobility.Install(lteEnbNodes);
    Ptr<ListPositionAllocator> mmwPositionAlloc = CreateObject<ListPositionAllocator>();
    uint32_t gridCols = static_cast<uint32_t>(std::ceil(std::sqrt(numGnbs)));
    std::vector<Vector> gnbPos;
    for (uint32_t g = 0; g < numGnbs; ++g)
    {
        double gx = (g % gridCols - (gridCols - 1) / 2.0) * gnbSpacing;
        double gy = (g / gridCols - (gridCols - 1) / 2.0) * gnbSpacing;
        gnbPos.emplace_back(gx, gy, 10.0);
        mmwPositionAlloc->Add(gnbPos.back());
    }
    enbMobility.SetPositionAllocator(mmwPositionAlloc);
    enbMobility.Install(mmWaveEnbNodes);
    BuildingsHelper::Install(lteEnbNodes);
    BuildingsHelper::Install(mmWaveEnbNodes);

    MobilityHelper ueMobility;
    ueMobility.SetMobilityModel("ns3::WaypointMobilityModel");
    ueMobility.Install(ueNodes);
    BuildingsHelper::Install(ueNodes);
    for (uint32_t u = 0; u < numUes; ++u)
    {
        Vector anchor = gnbPos[u % numGnbs];
        double angle = (u / numGnbs) * 2.1 + (u % numGnbs) * 0.7;
        double startDist = movingUes ? 30.0 + 10.0 * (u / numGnbs) : ueDistance + 8.0 * u;
        double endDist = movingUes ? 90.0 + 10.0 * (u / numGnbs) : startDist;
        auto mobility = ueNodes.Get(u)->GetObject<WaypointMobilityModel>();
        mobility->AddWaypoint(Waypoint(Seconds(0.0),
                                       Vector(anchor.x + startDist * std::cos(angle),
                                              anchor.y + startDist * std::sin(angle),
                                              1.5)));
        mobility->AddWaypoint(Waypoint(Seconds(simTime - 1.0),
                                       Vector(anchor.x + endDist * std::cos(angle + 0.9),
                                              anchor.y + endDist * std::sin(angle + 0.9),
                                              1.5)));
    }

    NetDeviceContainer lteEnbDevs = mmwaveHelper->InstallLteEnbDevice(lteEnbNodes);
    NetDeviceContainer mmWaveEnbDevs = mmwaveHelper->InstallEnbDevice(mmWaveEnbNodes);
    for (uint32_t g = 0; g < mmWaveEnbDevs.GetN(); ++g)
    {
        g_gnbPhys.push_back(DynamicCast<MmWaveEnbNetDevice>(mmWaveEnbDevs.Get(g))->GetPhy());
    }
    NetDeviceContainer mcUeDevs = mmwaveHelper->InstallMcUeDevice(ueNodes);

    internet.Install(ueNodes);
    Ipv4InterfaceContainer ueIpIface = epcHelper->AssignUeIpv4Address(NetDeviceContainer(mcUeDevs));
    for (uint32_t u = 0; u < ueNodes.GetN(); ++u)
    {
        Ptr<Ipv4StaticRouting> ueStaticRouting =
            ipv4RoutingHelper.GetStaticRouting(ueNodes.Get(u)->GetObject<Ipv4>());
        ueStaticRouting->SetDefaultRoute(epcHelper->GetUeDefaultGatewayAddress(), 1);
    }
    mmwaveHelper->AddX2Interface(lteEnbNodes, mmWaveEnbNodes);
    mmwaveHelper->AttachToClosestEnb(mcUeDevs, mmWaveEnbDevs, lteEnbDevs);

    // KPI collection hooks on each UE mmWave DL PHY.
    for (uint32_t u = 0; u < mcUeDevs.GetN(); ++u)
    {
        Ptr<McUeNetDevice> dev = DynamicCast<McUeNetDevice>(mcUeDevs.Get(u));
        uint64_t imsi = dev->GetImsi();
        Ptr<MmWaveUePhy> phy = dev->GetMmWavePhy();
        g_ueKpis[imsi].imsi = imsi;
        g_ueKpis[imsi].phy = phy;
        Ptr<mmWaveChunkProcessor> powerProc = Create<mmWaveChunkProcessor>();
        powerProc->AddCallback(MakeBoundCallback(&PowerChunkCallback, imsi));
        phy->GetDlSpectrumPhy()->AddDataPowerChunkProcessor(powerProc);
        Ptr<mmWaveChunkProcessor> sinrProc = Create<mmWaveChunkProcessor>();
        sinrProc->AddCallback(MakeBoundCallback(&SinrChunkCallback, imsi));
        phy->GetDlSpectrumPhy()->AddDataSinrChunkProcessor(sinrProc);
        auto config = phy->GetConfigurationParameters();
        g_bandwidthMHz = config->GetBandwidth() / 1e6;
        g_numRb = config->GetNumRb();
        NS_LOG_UNCOND("UE imsi=" << imsi << " BW=" << g_bandwidthMHz << " MHz RBs=" << g_numRb);
    }

    // DL UDP traffic per UE (drives DL data chunks / CQI).
    uint16_t dlPort = 1234;
    ApplicationContainer serverApps;
    ApplicationContainer clientApps;
    for (uint32_t u = 0; u < ueNodes.GetN(); ++u)
    {
        UdpServerHelper dlPacketSinkHelper(dlPort);
        serverApps.Add(dlPacketSinkHelper.Install(ueNodes.Get(u)));
        UdpClientHelper dlClient(ueIpIface.GetAddress(u), dlPort);
        dlClient.SetAttribute("Interval", TimeValue(MicroSeconds(2000)));
        dlClient.SetAttribute("PacketSize", UintegerValue(1280));
        dlClient.SetAttribute("MaxPackets", UintegerValue(0xFFFFFFFF));
        clientApps.Add(dlClient.Install(remoteHost));
    }
    serverApps.Start(Seconds(0.1));
    clientApps.Start(Seconds(0.2));
    clientApps.Stop(Seconds(simTime - 0.5));

    g_csv.open(csvFile);
    g_csv << "sim_time_s,ue_id,x_m,y_m,rsrp_dbm,rsrq_db,sinr_db,cqi,mcs,bandwidth_mhz\n";

    if (enableE2)
    {
        e2node::Config config;
        config.ricIp = ricIp;
        config.ricPort = ricPort;
        config.localIp = localIp;
        config.gnbId = gnbId;
        // E2SM-RC Style2/Action6 slice PRB quota -> gNB DL TxPower mapping
        // (scenario has no slicing scheduler): dedicated ratio 100 = 30 dBm
        // (default), 0 = 10 dBm. Observable as RSRP/SINR shift in KPM.
        config.onControl = [](const e2node::rc::ControlRequest& ctrl, std::string*) {
            double txPowerDbm = 10.0 + 0.2 * ctrl.dedicatedPrbRatio;
            for (auto& phy : g_gnbPhys)
            {
                phy->SetTxPower(txPowerDbm);
                // TX PSD is only rebuilt in SetSubChannels(); re-apply
                // full RB mask so the new power takes effect.
                std::vector<int> mask;
                for (uint32_t rb = 0; rb < g_numRb; ++rb)
                {
                    mask.push_back(static_cast<int>(rb));
                }
                phy->SetSubChannels(mask);
            }
            std::cout << "[scenario] RC control: dedicated PRB ratio="
                      << ctrl.dedicatedPrbRatio << " -> gNB TxPower="
                      << txPowerDbm << " dBm" << std::endl;
            return true;
        };
        g_e2Node = std::make_unique<e2node::E2Node>(config);
        NS_LOG_UNCOND("Connecting E2 node to RIC at " << ricIp << ":" << ricPort << " ...");
        if (!g_e2Node->Connect())
        {
            NS_LOG_UNCOND("ERROR: E2 connect/setup failed");
            return 1;
        }
        NS_LOG_UNCOND("E2 setup complete, waiting for KPI monitor xApp subscription...");
        NS_LOG_UNCOND("E2 node RAN name (meid): " << g_e2Node->RanName());
        for (int waited = 0; waited < 120 && !g_e2Node->subscriptionActive(); ++waited)
        {
            g_e2Node->Poll(1000);
        }
        if (!g_e2Node->subscriptionActive())
        {
            NS_LOG_UNCOND("WARNING: no subscription within timeout, running offline");
        }
        else
        {
            NS_LOG_UNCOND("Subscription active: period="
                          << g_e2Node->reportingPeriodMs() << " ms");
        }
    }

    Simulator::Schedule(Seconds(1.0), &ReportKpis, reportPeriod);
    Simulator::Stop(Seconds(simTime));
    Simulator::Run();

    if (g_e2Node)
    {
        // Flush final indications / let xApp print before exiting.
        g_e2Node->Poll(2000);
    }
    Simulator::Destroy();
    return 0;
}
