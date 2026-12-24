#!/usr/bin/env python3
"""Plot Scenario Zero KPIs from results/scenario-zero-kpi.csv."""
import csv, collections
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

rows = list(csv.DictReader(open("results/scenario-zero-kpi.csv")))
by_ue = collections.defaultdict(list)
for r in rows:
    by_ue[int(r["ue_id"])].append(r)

fig, axes = plt.subplots(2, 3, figsize=(15, 8))
fig.suptitle("Scenario Zero: 1 LTE eNB + 4 mmWave gNBs, 12 moving UEs\nKPI monitor (E2SM-KPM Style 5)", fontsize=13)
panels = [("rsrp_dbm", "RSRP (dBm)"), ("rsrq_db", "RSRQ (dB)"),
          ("sinr_db", "SINR (dB)"), ("cqi", "Wideband CQI"), ("mcs", "MCS")]
for ax, (key, title) in zip(axes.flat, panels):
    for ue, rs in sorted(by_ue.items()):
        ax.plot([float(r["sim_time_s"]) for r in rs],
                [float(r[key]) for r in rs], marker="o", ms=3, label=f"UE{ue}")
    ax.set_title(title); ax.set_xlabel("sim time (s)"); ax.grid(alpha=0.3)
ax = axes.flat[5]
for ue, rs in sorted(by_ue.items()):
    ax.plot([float(r["x_m"]) for r in rs], [float(r["y_m"]) for r in rs],
            marker="o", ms=3, label=f"UE{ue}")
for gx, gy in [(-100,-100),(100,-100),(-100,100),(100,100)]:
    ax.plot(gx, gy, "k^", ms=14)
ax.plot(0, 0, "rs", ms=10)
ax.set_title("UE tracks (▲ gNB, ■ LTE eNB)"); ax.set_xlabel("x (m)"); ax.set_ylabel("y (m)")
ax.grid(alpha=0.3); ax.set_aspect("equal", adjustable="datalim")
axes.flat[0].legend(ncol=3, fontsize=7)
plt.tight_layout()
plt.savefig("results/scenario-zero-kpi.png", dpi=150)
print("saved results/scenario-zero-kpi.png", len(rows), "rows,", len(by_ue), "UEs")
