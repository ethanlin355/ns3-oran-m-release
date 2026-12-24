# oran-interface: E2 termination for ns3-mmWave (KPI monitor scenario).
# Links the prebuilt libe2node.a from ../../../e2node (build it first:
#   make -C ../../../e2node -j2) plus libsctp.
set(E2NODE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../e2node")
if(NOT EXISTS "${E2NODE_DIR}/libe2node.a")
  message(FATAL_ERROR "libe2node.a not found in ${E2NODE_DIR}; run: make -C ${E2NODE_DIR} -j2")
endif()

build_lib(
  LIBNAME oran-interface
  SOURCE_FILES model/oran-interface.cc
  HEADER_FILES model/e2node.h model/kpm_aper.h model/rc_aper.h
  LIBRARIES_TO_LINK
    ${libcore}
    ${E2NODE_DIR}/libe2node.a
    sctp
)
