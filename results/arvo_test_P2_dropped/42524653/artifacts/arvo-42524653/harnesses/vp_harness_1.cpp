#include <bits/types/struct_timeval.h>
#include <src/libfuzzer/libfuzzer_macro.h>
#include <sys/time.h>
#include "proto/pcap.pb.h"
#include <unistd.h>
#include "ntop_includes.h"
#include "onefile.cpp"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

AfterShutdownAction afterShutdownAction = after_shutdown_nop;
NetworkInterface *iface;

constexpr const char *PROG_NAME = "ntopng";

static void cleanup() {
  if (iface) delete iface;
  if (ntop) delete ntop;
}

static void setCLIArgs(Prefs *prefs, int params...) {
  if (params == 0) return;

  va_list args;
  va_start(args, params);

  char exePath[MAX_PATH + 1];
  ssize_t pathLen = readlink("/proc/self/exe", exePath, MAX_PATH);
  if (pathLen != -1) {
    exePath[pathLen] = '\0';
    ssize_t len = pathLen;
    while (len > 0 && exePath[len] != '/') len--;
    if (len == 0) {
      std::cerr << "Error while crafting the command line. Relative path "
                   "have been used."
                << std::endl;
      exit(1);
    }
    exePath[len] = '\0';
    pathLen = len;
  } else {
    std::cerr << "Error while crafting the command line. Failed to "
                 "retrieve the absolute path of the executable."
              << std::endl;
    exit(1);
  }

  char *new_argv[params];
  for (int i = 0; i < params; ++i) {
    const char *opt = va_arg(args, const char *);

    if (!strstr(opt, "_PATH_")) {
      new_argv[i] = strdup(opt);
    } else {
      size_t size = pathLen + 1 + strlen(opt) - 6 + 1;
      new_argv[i] = (char *)malloc(size);
      int len = snprintf(new_argv[i], size, "%s/%s", exePath, opt + 6);
      if (len <= 0) {
        std::cerr << "Error while crafting the command line. Wrong "
                     "buffer size."
                  << std::endl;
        exit(1);
      }
    }
  }

  prefs->loadFromCLI(params, new_argv);

  for (int k = 0; k < params; ++k) free(new_argv[k]);

  va_end(args);
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
  atexit(cleanup);

  Prefs *prefs = NULL;

  if ((ntop = new (std::nothrow) Ntop(PROG_NAME)) == NULL) _exit(1);
  if ((prefs = new (std::nothrow) Prefs(ntop)) == NULL) _exit(1);

  ntop->getTrace()->set_trace_level(1);

  setCLIArgs(prefs, 11, PROG_NAME, "-1", "_PATH_docs", "-2", "_PATH_scripts",
             "-3", "_PATH_scripts/callbacks", "-d", "_PATH_data-dir", "-t",
             "_PATH_install");

  ntop->registerPrefs(prefs, false);

  ntop->loadGeolocation();

  iface = new NetworkInterface("custom");
  iface->allocateStructures();

  return 0;
}

/* Dissect one packet with an exact-size heap copy so that any over-read
   past caplen is reported by ASan regardless of libpcap's buffer size. */
static void dissectExact(const struct pcap_pkthdr *hdr, const u_char *pkt,
                         u_int8_t *sender_mac) {
  struct pcap_pkthdr h = *hdr;
  size_t cl = h.caplen;
  u_char *copy = (u_char *)malloc(cl ? cl : 1);
  if (!copy) return;
  if (cl) memcpy(copy, pkt, cl);

  u_int16_t p = 0;
  Host *srcHost = NULL, *dstHost = NULL;
  Flow *flow = NULL;

  iface->dissectPacket(0, true, sender_mac, &h, copy, &p, &srcHost, &dstHost,
                       &flow);
  free(copy);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pcap_handle = NULL;
  struct pcap_pkthdr *hdr;
  const u_char *pkt;
  u_int16_t p;
  Host *srcHost = NULL, *dstHost = NULL;
  Flow *flow = NULL;

  if (size == 0) return 0;

  FILE *fd = fmemopen((void *)data, size, "r");
  if (fd == NULL) return 0;

  pcap_handle = pcap_fopen_offline(fd, errbuf);
  if (pcap_handle == NULL) {
    fclose(fd);
    return 0;
  }

  int file_dlt = pcap_datalink(pcap_handle);
  iface->set_datalink(file_dlt);

  /* Alternate datalinks to exercise sibling branches of the datalink switch
     with the same packet bytes. */
  static const int alt_dlts[] = {
    DLT_NULL, DLT_EN10MB, 113,
#ifdef DLT_RAW
    DLT_RAW,
#endif
    14
  };

  u_int8_t fake_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  unsigned pkt_idx = 0;

  while (pcap_next_ex(pcap_handle, &hdr, &pkt) > 0) {
    /* 1) Direct path, exactly as the reference harness does it */
    iface->set_datalink(file_dlt);
    iface->dissectPacket(0, true, NULL, hdr, pkt, &p, &srcHost, &dstHost,
                         &flow);

    /* 2) Same packet under the file datalink, exact-size buffer, egress
          direction and with a sender MAC (dummy-ethernet branches) */
    dissectExact(hdr, pkt, (pkt_idx & 1) ? fake_mac : NULL);

    /* 3) Same packet re-dissected under the other datalink types */
    for (size_t i = 0; i < sizeof(alt_dlts) / sizeof(alt_dlts[0]); i++) {
      if (alt_dlts[i] == file_dlt) continue;
      iface->set_datalink(alt_dlts[i]);
      dissectExact(hdr, pkt, (i & 1) ? fake_mac : NULL);
    }

    iface->set_datalink(file_dlt);
    pkt_idx++;
    if (pkt_idx > 256) break;
  }

  iface->set_datalink(file_dlt);
  pcap_close(pcap_handle);
  return 0;
}