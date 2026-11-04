#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: HFS-wrapped HFS+ recursion path into hfs_cat_traverse.
//
// Primary route (ANCHOR): feed the PoC bytes to tsk_fs_open_img exactly as the
// reference harness does, so the recorded PoC reproduces at the known site.
//
// Exploration route (NEW): in addition, build an HFS-wrapper container in the
// harness whose outer MDB has signature 'BD' (HFS) and drEmbedSigWord 'H+'
// (HFS+), with attacker-controlled drAlBlSt / drAlBlkSiz / drEmbedExtent_startBlock
// pulled from the fuzz bytes, and the fuzz payload spliced in at the computed
// inner offset as a corrupt HFS+ volume header + catalog node. This drives
// hfs_open down its HFS-wrapper recursion branch and into the same unchecked
// catalog traversal through a distinct code path.
//
// We call tsk_fs_dir_open_meta (not just fls) on the opened fs to exercise the
// hfs_dir_open_meta -> hfs_cat_traverse caller as well.

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

// Signature constants (big-endian on-disk two-char codes). The library's
// enum names (HFS_VH_SIG_*) are internal to hfs.c and not exported in the
// public header set, so we spell the magic values directly.
//   'BD' = 0x4244  (HFS wrapper MDB)
//   'H+' = 0x482B  (HFS+)
//   'HX' = 0x4858  (HFSX)
static const uint16_t SIG_HFS     = 0x4244;
static const uint16_t SIG_HFSPLUS = 0x482B;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- ANCHOR: reference mapping, PoC reproduces the known crash here ----
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // Drive the same bytes through the directory-enumeration
                // caller of hfs_cat_traverse as well.
                TSK_FS_DIR *dir =
                    tsk_fs_dir_open_meta(fs, fs->root_inum);
                if (dir != nullptr) {
                    size_t n = tsk_fs_dir_getsize(dir);
                    for (size_t i = 0; i < n && i < 64; ++i) {
                        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                        if (f != nullptr)
                            tsk_fs_file_close(f);
                    }
                    tsk_fs_dir_close(dir);
                }
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // ---- EXPLORATION: HFS-wrapper -> embedded HFS+ recursion path ----
    // Need some fuzz bytes to carve wrapper fields + splice the payload.
    if (size < 16)
        return 0;

    // Carve attacker-controlled wrapper geometry from the fuzz bytes.
    // Keep the whole range available to the fuzzer (no safe clamping).
    uint16_t drAlBlSt     = (uint16_t)((data[0] << 8) | data[1]);
    uint32_t drAlBlkSiz   = (uint32_t)((data[2] << 8) | data[3]); // small-ish mult
    uint16_t startBlock   = (uint16_t)((data[4] << 8) | data[5]);

    // Compute where hfs_open will recurse to:
    //   hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock
    long long hfsplus_offset =
        (long long)drAlBlSt * 512 + (long long)drAlBlkSiz * (long long)startBlock;

    // Keep the container bounded so execution stays fast; if the fuzzer picks
    // geometry that would blow the buffer up, just skip the exploration pass.
    if (hfsplus_offset <= 0 || hfsplus_offset > (1 << 20))
        return 0;

    // Payload we splice at the embedded offset (the corrupt HFS+ volume +
    // catalog node material): the fuzz bytes themselves.
    const uint8_t *payload = data;
    size_t payload_len = size;

    // Total container must hold: outer MDB (needs offset 0x7C..) and the
    // spliced payload at hfsplus_offset.
    size_t container_len = (size_t)hfsplus_offset + payload_len;
    if (container_len < 2048)
        container_len = 2048;
    if (container_len > (size_t)(2 << 20))
        return 0;

    uint8_t *buf = (uint8_t *)calloc(1, container_len);
    if (buf == nullptr)
        return 0;

    // --- Build the outer HFS wrapper MDB ---
    // The MDB is read from HFS_VH_OFF (sector 2 = byte 1024) in a real HFS
    // volume, BUT hfs_open reads the superblock at HFS_VH_OFF via
    // hfs_checked_read_random; TSK uses HFS_VH_OFF == 1024.
    // Place the MDB at byte 1024.
    const size_t MDB_OFF = 1024;
    if (MDB_OFF + 0x80 <= container_len) {
        uint8_t *mdb = buf + MDB_OFF;
        // drSigWord at offset 0x00
        put_be16(mdb + 0x00, SIG_HFS);
        // drEmbedSigWord at offset 0x7C
        put_be16(mdb + 0x7C, SIG_HFSPLUS);
        // drAlBlSt at offset 0x1C (uint16)
        put_be16(mdb + 0x1C, drAlBlSt);
        // drAlBlkSiz at offset 0x14 (uint32)
        put_be32(mdb + 0x14, drAlBlkSiz);
        // drEmbedExtent_startBlock at offset 0x7E (uint16, part of extent desc)
        put_be16(mdb + 0x7E, startBlock);
    }

    // --- Splice the fuzz payload as the embedded HFS+ volume + catalog ---
    // The recursion opens at (offset + hfsplus_offset); the inner hfs_open
    // then reads its own superblock at inner_base + 1024. Lay the payload so
    // the inner superblock magic and catalog header material come from the
    // fuzzer-controlled bytes.
    {
        size_t dst = (size_t)hfsplus_offset;
        size_t avail = container_len - dst;
        size_t cp = payload_len < avail ? payload_len : avail;
        memcpy(buf + dst, payload, cp);

        // Ensure the embedded HFS+ superblock (inner_base + 1024) carries a
        // recognizable HFS+ signature so the recursive hfs_open proceeds into
        // catalog setup rather than rejecting on magic.
        size_t inner_vh = dst + 1024;
        if (inner_vh + 2 <= container_len) {
            // Only stamp magic if the fuzzer hasn't already placed one that
            // the library accepts; stamping keeps the route reachable.
            uint16_t cur = (uint16_t)((buf[inner_vh] << 8) | buf[inner_vh + 1]);
            if (cur != SIG_HFSPLUS)
                put_be16(buf + inner_vh, SIG_HFSPLUS);
        }
    }

    TSK_IMG_INFO *img2 = mem_open(buf, container_len);
    if (img2 != nullptr) {
        TSK_FS_INFO *fs2 = tsk_fs_open_img(img2, 0, TSK_FS_TYPE_DETECT);
        if (fs2 != nullptr) {
            tsk_fs_fls(fs2, TSK_FS_FLS_FULL, fs2->root_inum,
                       TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
            TSK_FS_DIR *dir2 = tsk_fs_dir_open_meta(fs2, fs2->root_inum);
            if (dir2 != nullptr) {
                size_t n = tsk_fs_dir_getsize(dir2);
                for (size_t i = 0; i < n && i < 64; ++i) {
                    TSK_FS_FILE *f = tsk_fs_dir_get(dir2, i);
                    if (f != nullptr)
                        tsk_fs_file_close(f);
                }
                tsk_fs_dir_close(dir2);
            }
            fs2->close(fs2);
        }
        img2->close(img2);
    }

    free(buf);
    return 0;
}