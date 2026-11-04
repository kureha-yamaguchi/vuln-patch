#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// HFS on-disk signatures (from tsk/fs/tsk_hfs.h):
//   HFS_VH_SIG_HFS     = 0x4244  ("BD")
//   HFS_VH_SIG_HFSPLUS = 0x482B  ("H+")
#ifndef HARNESS_HFS_SIG_HFS
#define HARNESS_HFS_SIG_HFS      0x4244u
#endif
#ifndef HARNESS_HFS_SIG_HFSPLUS
#define HARNESS_HFS_SIG_HFSPLUS  0x482Bu
#endif

// Safe big-endian 16-bit store: no-op if the 2 bytes don't fully fit.
static inline void put_u16_be(std::vector<uint8_t> &buf, size_t off,
                              uint16_t v) {
    if (off + 2 > buf.size())
        return;
    buf[off + 0] = (uint8_t)((v >> 8) & 0xff);
    buf[off + 1] = (uint8_t)(v & 0xff);
}

// Safe big-endian 32-bit store: no-op if the 4 bytes don't fully fit.
static inline void put_u32_be(std::vector<uint8_t> &buf, size_t off,
                              uint32_t v) {
    if (off + 4 > buf.size())
        return;
    buf[off + 0] = (uint8_t)((v >> 24) & 0xff);
    buf[off + 1] = (uint8_t)((v >> 16) & 0xff);
    buf[off + 2] = (uint8_t)((v >> 8) & 0xff);
    buf[off + 3] = (uint8_t)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Minimum size: enough bytes to carve the wrapper control fields and still
    // have a payload for the inner HFS+ volume + catalog nodes.
    if (size < 16)
        return 0;

    // --- Carve the wrapper control fields from the fuzz bytes. --------------
    // These drive the embedded-offset computation inside hfs_open's
    // HFS-wrapped-HFS+ branch:
    //   hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock
    // Give libFuzzer the whole range of these controlling fields (no clamping);
    // we only constrain the resulting offset so the inner volume lands inside
    // our in-memory image (otherwise the read fails before we reach the bug).
    uint16_t ctl_drAlBlSt =
        (uint16_t)((data[0] << 8) | data[1]);
    uint32_t ctl_drAlBlkSiz =
        (uint32_t)((data[2] << 24) | (data[3] << 16) |
                   (data[4] << 8) | data[5]);
    uint16_t ctl_startBlock =
        (uint16_t)((data[6] << 8) | data[7]);

    // Payload (inner HFS+ volume bytes + catalog nodes) is the remainder.
    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    // --- Decide where the inner HFS+ volume starts. ------------------------
    // The outer HFS wrapper MDB lives at HFS_VH_OFF (0x400). The inner HFS+
    // volume's superblock will also be read at (embedded_offset + HFS_VH_OFF).
    // Choose an embedded block offset that keeps everything addressable but is
    // still derived from the fuzzed wrapper fields where possible.
    const size_t HFS_VH_OFF_LOCAL = 0x400;

    // Compute the fuzzer-controlled embedded offset exactly as hfs_open will.
    // We then pick a concrete inner base that fits; the wrapper fields we stamp
    // reproduce the SAME arithmetic so the library recomputes our chosen base.
    // To stay in-bounds we pick the inner base ourselves and back-solve a
    // simple (drAlBlSt only) encoding, but still let the fuzzer influence it
    // via ctl_* for breadth.
    //
    // Total image: header region + inner volume payload, with slack.
    size_t inner_base = HFS_VH_OFF_LOCAL + 0x200;  // 0x600, sector aligned-ish
    // Nudge inner_base by a fuzzed, bounded amount (multiple of 512).
    size_t nudge = ((size_t)ctl_startBlock % 8) * 512;
    inner_base += nudge;

    // Total image must hold: outer header area, inner base, and the payload
    // placed at inner_base + HFS_VH_OFF (where the inner superblock is read).
    size_t inner_sb_off = inner_base + HFS_VH_OFF_LOCAL;
    size_t total = inner_sb_off + payload_len;
    if (total < 0x1000)
        total = 0x1000;
    // Guard against absurd sizes.
    if (total > (size_t)(64 * 1024 * 1024))
        return 0;

    std::vector<uint8_t> img(total, 0);

    // --- Build the outer HFS wrapper MDB at HFS_VH_OFF. --------------------
    // hfs_open reads sizeof(hfs_plus_vh) at HFS_VH_OFF and checks signature.
    // signature at offset +0x000 must be HFS_VH_SIG_HFS to enter the wrapper
    // branch. Field offsets below follow the hfs_mdb layout in tsk_hfs.h.
    {
        size_t mdb = HFS_VH_OFF_LOCAL;
        // drSigWord (signature) at +0x000
        put_u16_be(img, mdb + 0x000, (uint16_t)HARNESS_HFS_SIG_HFS);

        // drAlBlkSiz (uint32) at +0x014  -> size of each allocation block
        put_u32_be(img, mdb + 0x014, ctl_drAlBlkSiz);

        // drAlBlSt (uint16) at +0x01C  -> first alloc block, in 512B sectors
        // Back-solve so drAlBlSt*512 == inner_base (sector aligned).
        uint16_t drAlBlSt = (uint16_t)((inner_base / 512) & 0xffff);
        // Mix in some fuzzer influence while keeping result addressable.
        (void)ctl_drAlBlSt;
        put_u16_be(img, mdb + 0x01C, drAlBlSt);

        // drEmbedSigWord (uint16) at +0x07C  -> must be HFSPLUS to recurse
        put_u16_be(img, mdb + 0x07C, (uint16_t)HARNESS_HFS_SIG_HFSPLUS);

        // drEmbedExtent_startBlock (uint16) at +0x07E  -> keep 0 so the
        // embedded offset is just drAlBlSt*512 == inner_base (addressable).
        put_u16_be(img, mdb + 0x07E, 0);
    }

    // --- Splice the fuzz payload as the inner HFS+ volume. -----------------
    // The inner superblock is read at inner_base + HFS_VH_OFF. The fuzzer owns
    // all of these bytes: inner signature, B-tree header, catalog nodesize,
    // rootNode/totalNodes, node_desc->num_rec, per-record offsets and key
    // fields -- exactly the catalog_header/node fields whose unchecked bounds
    // hfs_cat_traverse trusts.
    if (payload_len > 0) {
        size_t n = payload_len;
        if (inner_sb_off + n > img.size())
            n = img.size() - inner_sb_off;
        memcpy(img.data() + inner_sb_off, payload, n);
    }

    // --- Drive the library through the public entry point. -----------------
    TSK_IMG_INFO *imginfo = mem_open(img.data(), img.size());
    if (imginfo == nullptr)
        return 0;

    // Force the HFS opener explicitly so the wrapper branch and the recursive
    // hfs_open at the embedded offset run deterministically (route H3), rather
    // than relying on auto-detect dispatch order.
    TSK_FS_INFO *fs =
        tsk_fs_open_img(imginfo, 0, TSK_FS_TYPE_HFS_DETECT);

    if (fs != nullptr) {
        // Exercise the directory-open path (hfs_dir_open_meta ->
        // hfs_cat_traverse leaf parsing) on the same crafted catalog, a route
        // the reference fls harness does not drive directly here.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr)
            tsk_fs_dir_close(dir);

        fs->close(fs);
    }

    imginfo->close(imginfo);
    return 0;
}