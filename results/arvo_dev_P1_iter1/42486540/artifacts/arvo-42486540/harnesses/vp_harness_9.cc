// Variant-analysis harness for the hfs_cat_traverse heap-buffer-overflow.
//
// The original crash is reached through tsk_fs_open_img(..., TSK_FS_TYPE_HFS_DETECT)
// -> hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse, where the fixed-size
// node buffer (tsk_malloc(nodesize)) is indexed by record offsets taken directly
// from attacker-controlled bytes without a lower-bound/consistency check.
//
// This harness takes a DIFFERENT route into the SAME region and adds an oracle
// that fires where no sanitizer does:
//
//   * It drives the recorded PoC bytes (same mem_open(data,size) mapping as the
//     reference target) first through the explicit-type HFS entry point
//     (hfs_open via tsk_fs_open_img with TSK_FS_TYPE_HFS_DETECT, test==1) — a
//     call the generic FSTYPE-templated reference target does not make — so if a
//     fault occurs here the stack differs from the walked path.
//
//   * It then opens the filesystem and, when an HFS fs is produced, routes the
//     SAME parsed state through hfs_dir_open_meta (via tsk_fs_dir_open_meta) and
//     hfs_cat_get_record_offset (reached internally through tsk_fs_path2inum /
//     directory enumeration), which are additional callers of hfs_cat_traverse
//     per the call graph but which no existing target reaches.
//
//   * ORACLE [oracle:hfs-nodesize]: hfs_cat_traverse allocates a buffer of
//     exactly `nodesize` bytes and then dereferences node_desc (a
//     hfs_btree_node) and reads record offsets at node[nodesize - (rec+1)*2].
//     Any correct implementation must have nodesize >= sizeof(hfs_btree_node)
//     and the per-record 2-byte offset slots must fit within the node. We read
//     the catalog header's nodesize from the mounted HFS_INFO and report a
//     structural inconsistency (nodesize smaller than the node descriptor it is
//     required to hold) before it can be used as an allocation size that is then
//     over-indexed. This catches a fix that merely suppressed the ASAN symptom
//     without rejecting the inconsistent nodesize.
//
// The input-to-API mapping (mem_open(data, size)) is kept identical to the
// reference harness so the recorded PoC remains a valid seed.

#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

// We need the internal HFS layout to run the structural oracle. These are
// project headers reachable through the same include root as tsk_tools_i.h.
#include "sleuthkit/tsk/fs/tsk_hfs.h"

namespace {

// Structural oracle: validate the catalog B-tree header's node size against the
// minimum size required to hold the node descriptor that hfs_cat_traverse
// dereferences. A violation here is a genuine inconsistency: the same bytes that
// size the tsk_malloc(nodesize) buffer also claim a node too small to legally
// contain the structure the traversal code reads out of it.
void run_nodesize_oracle(TSK_FS_INFO *fs) {
    if (fs == nullptr)
        return;
    if (!TSK_FS_TYPE_ISHFS(fs->ftype))
        return;

    HFS_INFO *hfs = reinterpret_cast<HFS_INFO *>(fs);

    uint16_t nodesize =
        tsk_getu16(fs->endian, hfs->catalog_header.nodesize);

    // Node descriptor the traversal immediately casts `node` to.
    const uint16_t min_desc = (uint16_t) sizeof(hfs_btree_node);

    // A node that claims at least one index/leaf record also needs room for at
    // least that record's 2-byte offset entry at the tail of the node.
    if (nodesize != 0 && nodesize < min_desc) {
        fprintf(stderr,
                "[oracle:hfs-nodesize] catalog nodesize=%u < "
                "sizeof(hfs_btree_node)=%u; buffer sized by this value is "
                "over-indexed by hfs_cat_traverse\n",
                (unsigned) nodesize, (unsigned) min_desc);
        std::abort();
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: the whole input is the
    // disk image. This keeps the recorded PoC a valid seed.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // --- EXPLORE BEFORE ANCHOR -------------------------------------------
    // Route the SAME input through the explicit HFS detection entry point with
    // test==1 (a call the generic FSTYPE reference target never makes). This
    // drives hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse along a
    // stack distinct from the walked path. If it survives, we also get a
    // mounted HFS handle to run the structural oracle and deeper calls on.
    {
        tsk_error_reset();
        TSK_FS_INFO *hfs_fs =
            tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
        if (hfs_fs != nullptr) {
            // Structural consistency oracle on the parsed HFS metadata.
            run_nodesize_oracle(hfs_fs);

            // Sibling caller of hfs_cat_traverse: directory open by meta addr,
            // which goes through hfs_dir_open_meta -> hfs_cat_get_record_offset
            // -> hfs_cat_traverse. Exercise both the root inum and a few
            // attacker-influenced addresses so mutations can steer traversal.
            {
                TSK_FS_DIR *dir =
                    tsk_fs_dir_open_meta(hfs_fs, hfs_fs->root_inum);
                if (dir != nullptr) {
                    size_t n = tsk_fs_dir_getsize(dir);
                    for (size_t i = 0; i < n && i < 64; ++i) {
                        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                        if (f != nullptr)
                            tsk_fs_file_close(f);
                    }
                    tsk_fs_dir_close(dir);
                }
            }

            // Another caller path: path2inum walks the catalog tree too.
            {
                TSK_INUM_T result = 0;
                tsk_fs_path2inum(hfs_fs, "/", &result, nullptr);
            }

            // Derive an alternate meta address from the input bytes so
            // mutations can reach other catalog nodes via the sibling path.
            if (size >= 8) {
                TSK_INUM_T alt =
                    (TSK_INUM_T) (((uint64_t) data[0]) |
                                  ((uint64_t) data[1] << 8) |
                                  ((uint64_t) data[2] << 16) |
                                  ((uint64_t) data[3] << 24));
                TSK_FS_DIR *dir2 = tsk_fs_dir_open_meta(hfs_fs, alt);
                if (dir2 != nullptr)
                    tsk_fs_dir_close(dir2);
            }

            hfs_fs->close(hfs_fs);
        }
    }

    // --- ANCHOR ----------------------------------------------------------
    // Finally, reproduce the reference target's generic path so the recorded
    // PoC still exercises the original call sequence on the fixed build.
    {
        tsk_error_reset();
        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
        if (fs != nullptr) {
            run_nodesize_oracle(fs);
            tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                       TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
            fs->close(fs);
        }
    }

    img->close(img);
    return 0;
}