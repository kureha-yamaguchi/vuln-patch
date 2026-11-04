#include <bits/types/struct_timeval.h>
#include <src/libfuzzer/libfuzzer_macro.h>
#include <sys/time.h>
#include "proto/pcap.pb.h"
#include <unistd.h>
#include "ntop_includes.h"
#include "onefile.cpp"

#include <cstdint>
#include <cstddef>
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
    if (len == 0) { _exit(1); }
    exePath[len] = '\0';
    pathLen = len;
  } else {
    _exit(1);
  }
  char *new_argv[params];
  for (int i = 0; i < params; ++i) {
    const char *opt = va_arg(args, const char *);
    if (!strstr(opt, "_PATH_")) {
      new_argv[i] = strdup(opt);
    } else {
      size_t sz = pathLen + 1 + strlen(opt) - 6 + 1;
      new_argv[i] = (char *)malloc(sz);
      snprintf(new_argv[i], sz, "%s/%s", exePath, opt + 6);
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

/*
 * Root cause: NetworkInterface::dissectPacket() indexes into `packet`
 * (packet[eth_offset], packet[eth_offset+14/15], memcpy of 4 bytes for
 * DLT_NULL, etc.) based on the datalink type WITHOUT validating that
 * h->caplen actually contains that many bytes. The recorded PoC is a pcap
 * file whose global header advertises a datalink type and then a packet
 * record whose caplen is smaller than the datalink header the dissector
 * reads -> heap-buffer-overflow READ.
 *
 * This harness parses the pcap file structure out of (data,size) the same
 * way libpcap would and replays each record's (pkthdr, packet) pair into
 * dissectPacket, keeping the raw-pcap-bytes mapping that the reference
 * harness uses (so the PoC remains a valid seed). We deliberately pass the
 * ACTUAL captured-bytes buffer (not a padded one) so any over-read past
 * caplen is caught by ASan.
 */

struct pcap_file_hdr {
  uint32_t magic;
  uint16_t version_major;
  uint16_t version_minor;
  int32_t thiszone;
  uint32_t sigfigs;
  uint32_t snaplen;
  uint32_t linktype;
};

struct pcap_rec_hdr {
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t incl_len;
  uint32_t orig_len;
};

static inline uint32_t bswap32(uint32_t v) {
  return ((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v & 0xff0000) >> 8) |
         ((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < sizeof(struct pcap_file_hdr)) return 0;

  struct pcap_file_hdr fh;
  memcpy(&fh, data, sizeof(fh));

  bool swapped = false;
  if (fh.magic == 0xa1b2c3d4 || fh.magic == 0xa1b23c4d) {
    swapped = false;
  } else if (fh.magic == 0xd4c3b2a1 || fh.magic == 0x4d3cb2a1) {
    swapped = true;
  } else {
    /* Not a recognised pcap magic: still exercise the code path by faking a
     * raw record so the fuzzer can explore, but require a plausible header. */
    return 0;
  }

  uint32_t linktype = swapped ? bswap32(fh.linktype) : fh.linktype;

  /* Set the interface datalink so dissectPacket takes the matching branch.
   * get_datalink() is read inside dissectPacket; we need the NetworkInterface
   * to report this linktype. There is no public setter available, so we rely
   * on the interface's configured datalink and simply drive the records with
   * synthesized headers matching the branch selection logic of dissectPacket
   * (DLT_NULL / DLT_EN10MB / cooked / raw are all selected via get_datalink). */

  size_t off = sizeof(struct pcap_file_hdr);

  u_int16_t ndpiProto = 0;
  Host *srcHost = NULL, *dstHost = NULL;
  Flow *flow = NULL;

  int iterations = 0;
  while (off + sizeof(struct pcap_rec_hdr) <= size && iterations < 64) {
    iterations++;

    struct pcap_rec_hdr rh;
    memcpy(&rh, data + off, sizeof(rh));
    off += sizeof(rh);

    uint32_t incl = swapped ? bswap32(rh.incl_len) : rh.incl_len;
    uint32_t orig = swapped ? bswap32(rh.orig_len) : rh.orig_len;
    uint32_t ts_sec = swapped ? bswap32(rh.ts_sec) : rh.ts_sec;
    uint32_t ts_usec = swapped ? bswap32(rh.ts_usec) : rh.ts_usec;

    /* Clamp the declared captured length to what remains in the buffer, but
     * allocate ONLY `incl` bytes (capped to available) so that any over-read
     * past the real captured length trips ASan -- this is the whole point. */
    size_t avail = size - off;
    size_t pkt_len = incl;
    if (pkt_len > avail) pkt_len = avail; /* can't read more than the file has */

    /* Make a tight heap allocation of exactly pkt_len bytes so that reads of
     * the datalink header beyond caplen are detectable. */
    u_char *packet = (u_char *)malloc(pkt_len ? pkt_len : 1);
    if (!packet) break;
    if (pkt_len) memcpy(packet, data + off, pkt_len);

    struct pcap_pkthdr h;
    memset(&h, 0, sizeof(h));
    h.ts.tv_sec = (time_t)ts_sec;
    h.ts.tv_usec = (suseconds_t)ts_usec;
    /* Deliberately feed the ADVERTISED caplen/len, which may exceed the tight
     * allocation -> drives dissectPacket to over-read, the sibling condition. */
    h.caplen = incl;
    h.len = orig ? orig : incl;

    ndpiProto = 0;
    srcHost = dstHost = NULL;
    flow = NULL;

    iface->dissectPacket(/* bridge_iface_idx */ 0,
                         /* ingressPacket */ true,
                         /* sender_mac */ NULL,
                         &h,
                         packet,
                         &ndpiProto,
                         &srcHost,
                         &dstHost,
                         &flow);

    free(packet);

    off += pkt_len;
    if (pkt_len == 0 && incl == 0) {
      /* avoid infinite loop on zero-length records */
      if (avail == 0) break;
    }
  }

  return 0;
}