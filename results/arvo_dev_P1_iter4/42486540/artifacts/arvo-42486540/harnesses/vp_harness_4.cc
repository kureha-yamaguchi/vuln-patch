#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdlib>
#include <cstring>

// HFS/HFS+ signature constants (from tsk/fs/tsk_hfs.h)
#ifndef HFS_VH_SIG_HFS
#define HFS_VH_SIG_HFS 0x4244
#endif
#ifndef HFS_VH_SIG_HFSPLUS
#define HFS_VH_SIG_HFSPLUS 0x482b
#endif

// Build an HFS wrapper MDB that points (via embedded-volume fields) at an
// inner HFS+ volume. The fuzzer owns the wrapper offset fields and the inner
// node bytes; we only pin the magic/version bytes so hfs_open takes the
// HFS-wrapped-HFS+ recursion branch (H4).
//
// Layout of the hfs_mdb header (big-endian), per TN1150 / tsk_hfs.h:
//   offset 0x400 (HFS_VH_OFF) in the volume:
//     +0x00 drSigWord           (2)  == HFS_VH_SIG_HFS
//     ...
//     drAlBlSt / drAlBlkSiz / drEmbedSigWord / drEmbedExtent_startBlock
// Rather than guess exact member offsets, we assemble the wrapper region by
// splicing the fuzz bytes wholesale and then overwriting only the two fixed
// magic words that gate the branch; the fuzzer discovers the rest.

static void put16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---------------------------------------------------------------
    // ROUTE 1 (anchor): identical byte->API mapping to the reference
    // harness so the recorded PoC still drives autodetect -> hfs_open
    // -> hfs_find_highest_inum -> hfs_cat_traverse. We additionally
    // exercise an UNCOVERED caller of hfs_cat_traverse by driving the
    // opened filesystem through tsk_fs_dir_open_meta (-> hfs_dir_open_meta).
    // ---------------------------------------------------------------
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // New route into hfs_cat_traverse: directory enumeration
                // through hfs_dir_open_meta (not reached by fls walk alone
                // before a successful open). Walk the root directory.
                TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
                if (dir != nullptr) {
                    size_t n = tsk_fs_dir_getsize(dir);
                    // Bound the loop so per-input work stays small.
                    if (n > 256) n = 256;
                    for (size_t i = 0; i < n; ++i) {
                        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                        if (f != nullptr) {
                            tsk_fs_file_close(f);
                        }
                    }
                    tsk_fs_dir_close(dir);
                }
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // ---------------------------------------------------------------
    // ROUTE 2 (H4 variant): build an HFS wrapper container in-harness
    // whose embedded-signature word selects the HFS+ recursion path.
    // hfs_open re-opens itself at hfsplus_offset computed from the
    // attacker-controlled wrapper fields, and the inner catalog header
    // (nodesize/rootNode/totalNodes) plus inner node bytes come straight
    // from the fuzz input -> same unchecked nodesize/offset assumption,
    // reached through the wrapper branch instead of a flat HFS+ volume.
    // ---------------------------------------------------------------
    if (size >= 8) {
        // The HFS+ superblock lives at HFS_VH_OFF (0x400) within the volume.
        // Make a container large enough to hold both the wrapper header at
        // 0x400 and an embedded inner volume whose own 0x400 offset lands
        // inside the fuzz payload.
        const size_t VH_OFF = 0x400;
        // Give the inner volume plenty of room so inner catalog reads land
        // inside our buffer (the overrun we want is the heap buffer
        // allocated from nodesize, not a short image read).
        const size_t container_sz = VH_OFF + 0x400 + size + 0x2000;
        uint8_t *buf = (uint8_t *)calloc(1, container_sz);
        if (buf != nullptr) {
            // Splice the raw fuzz bytes starting at the wrapper header so the
            // fuzzer controls drAlBlSt/drAlBlkSiz/drEmbedExtent_startBlock and
            // the inner HFS+ catalog header fields directly.
            size_t copy_at = VH_OFF;
            size_t copy_len = size;
            if (copy_at + copy_len > container_sz)
                copy_len = container_sz - copy_at;
            memcpy(buf + copy_at, data, copy_len);

            // Pin the outer signature so hfs_open recognises an HFS volume.
            put16be(buf + VH_OFF + 0x00, (uint16_t)HFS_VH_SIG_HFS);

            // Pin the embedded signature word so the wrapper branch is taken.
            // drEmbedSigWord sits at a fixed offset within hfs_mdb; the exact
            // offset is drawn from the fuzz input's first bytes so the fuzzer
            // can line it up, but we also stamp a known-good candidate at the
            // classic TN1150 offset (drEmbedSigWord = 0x7C within the MDB).
            if (VH_OFF + 0x7C + 2 <= container_sz)
                put16be(buf + VH_OFF + 0x7C, (uint16_t)HFS_VH_SIG_HFSPLUS);

            // Let the fuzzer also place the embedded-sig word at an offset it
            // chooses (carved from data), giving mutation room to discover the
            // real member layout without clamping the controlling fields.
            {
                uint16_t off_sel =
                    (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
                size_t emb_off = VH_OFF + (off_sel % 0x1F0);
                if (emb_off + 2 <= container_sz)
                    put16be(buf + emb_off, (uint16_t)HFS_VH_SIG_HFSPLUS);
            }

            TSK_IMG_INFO *img2 = mem_open(buf, container_sz);
            if (img2 != nullptr) {
                // Autodetect so hfs_open is invoked; the wrapper branch then
                // recurses into the embedded HFS+ volume and its catalog
                // B-tree traversal (hfs_find_highest_inum -> hfs_cat_traverse)
                // using the fuzz-controlled nodesize/offset fields.
                TSK_FS_INFO *fs2 =
                    tsk_fs_open_img(img2, 0, TSK_FS_TYPE_DETECT);
                if (fs2 != nullptr) {
                    TSK_FS_DIR *dir2 =
                        tsk_fs_dir_open_meta(fs2, fs2->root_inum);
                    if (dir2 != nullptr) {
                        size_t n2 = tsk_fs_dir_getsize(dir2);
                        if (n2 > 256) n2 = 256;
                        for (size_t i = 0; i < n2; ++i) {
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
        }
    }

    return 0;
}