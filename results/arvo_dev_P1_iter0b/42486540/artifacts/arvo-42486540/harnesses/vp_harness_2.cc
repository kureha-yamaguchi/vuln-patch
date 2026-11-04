#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Root-cause probe for the hfs_cat_traverse heap-buffer-overflow.
//
// Crash chain: tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse.
//
// The node buffer is sized by catalog_header.nodesize (hfs.c:731 malloc of
// `nodesize`) but index/leaf record processing walks offsets derived from the
// node's own (attacker controlled) contents -- rec_off, keylen, record offset
// table at node[nodesize - (rec+1)*2], etc. The sanity checks compare against
// `nodesize` but reads of size 1 can land one byte past the buffer when
// those on-disk offsets are at the edge of the node. Any path that reaches
// hfs_cat_traverse with a crafted catalog B-tree node is a sibling.
//
// The reference harness only drives the generic fls walk and never forces
// HFS autodetection beyond what the tsk_fs_fls path needs. Here we:
//   (1) keep the exact bytes-to-API mapping (mem_open(data,size)) so the
//       recorded PoC remains a valid seed;
//   (2) explicitly request the HFS opener (TSK_FS_TYPE_HFS_DETECT) which
//       forces hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse, rather
//       than relying on full autodetect ordering;
//   (3) also exercise the generic autodetect path and a directory-open path
//       (hfs_dir_open_meta is another caller of hfs_cat_traverse) so
//       mutations can reach the crash frame through several call sites.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16)
        return 0;

    // --- Primary anchored path: force the HFS opener directly. ---
    // This mirrors the PoC's byte mapping (no re-encoding, no length prefix)
    // while steering straight into hfs_open -> hfs_find_highest_inum ->
    // hfs_cat_traverse, the exact crash call chain.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs =
                tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
            if (fs != nullptr) {
                // Drive deeper into catalog traversal via directory walking,
                // which routes through hfs_dir_open_meta -> hfs_cat_traverse,
                // a sibling caller of the faulting function.
                TSK_FS_DIR *dir =
                    tsk_fs_dir_open_meta(fs, fs->root_inum);
                if (dir != nullptr) {
                    size_t n = tsk_fs_dir_getsize(dir);
                    // Cap iteration so a huge/corrupt count can't wedge us.
                    if (n > 4096) n = 4096;
                    for (size_t i = 0; i < n; ++i) {
                        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                        if (f != nullptr)
                            tsk_fs_file_close(f);
                    }
                    tsk_fs_dir_close(dir);
                }

                // The full recursive fls walk, as the reference harness does,
                // but on an fs we opened via the HFS-specific route.
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

                fs->close(fs);
            }
            img->close(img);
        }
    }

    // --- Secondary path: generic autodetect (reference-harness behaviour). ---
    // Mutations that no longer look "obviously HFS" to the direct opener may
    // still be accepted here and reach hfs_open during the autodetect loop.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // --- Tertiary path: non-zero offset re-entry. ---
    // hfs_open recurses on itself for HFS-wrapped HFS+ volumes using a
    // computed offset; exercising an attacker-influenced offset lets the
    // fuzzer explore the wrapper re-open branch that also feeds
    // hfs_find_highest_inum -> hfs_cat_traverse.
    {
        TSK_OFF_T off = (TSK_OFF_T)(data[0] | (data[1] << 8)) & 0xffff;
        off = (off % 0x4000);  // keep within a sane window of the image
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, off, TSK_FS_TYPE_HFS_DETECT);
            if (fs != nullptr) {
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    return 0;
}