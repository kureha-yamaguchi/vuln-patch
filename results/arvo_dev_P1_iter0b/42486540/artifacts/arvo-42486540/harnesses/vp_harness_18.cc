#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Root cause (from the crash report):
//   hfs_cat_traverse() in tsk/fs/hfs.c allocates a node buffer of size
//   `nodesize = tsk_getu16(..., hfs->catalog_header.nodesize)` (line 731),
//   then walks index-node records using offsets read from WITHIN that same
//   node (`rec_off = tsk_getu16(&node[nodesize - (rec+1)*2])`). The
//   bounds check uses `rec_off > nodesize` (off-by-one: should be >=), and
//   subsequent key/record reads trust `rec_off` as a valid offset into a
//   `nodesize`-byte buffer. A hostile catalog B-tree therefore reads past
//   the end of the heap buffer (the READ-of-size-1 at hfs.c:839).
//
// The reported crash was found via the generic fls path
// (tsk_fs_open_img -> hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse).
//
// This harness anchors on the SAME input->API mapping as the reference
// harness (raw bytes -> mem_open -> tsk_fs_open_img), so the recorded PoC
// stays valid as a seed, but it DIVERGES in two ways to produce distinct
// evidence:
//
//   1) Different entry path / call sequence into the region: instead of
//      (or in addition to) driving the catalog traversal only via the
//      hidden hfs_find_highest_inum call inside hfs_open, we additionally
//      drive hfs_dir_open_meta -> hfs_cat_traverse by walking directories
//      (tsk_fs_dir_open_meta / tsk_fs_dir_get). This exercises
//      hfs_cat_get_record_offset -> hfs_cat_traverse, a SIBLING caller of
//      the same vulnerable traversal, so the stack to any fault differs.
//
//   2) A metamorphic/oracle check that no sanitizer performs: we verify a
//      structural invariant of hfs_open's result that must hold for any
//      correct HFS implementation -- root_inum and first_inum/last_inum
//      must be internally consistent (first <= root <= last, and last
//      must be >= first). If hfs_find_highest_inum returned a bogus
//      highest-inum because of a corrupted catalog traversal (the exact
//      failure mode the reported bug sits next to), this relation breaks
//      silently without any memory error. We report it tagged.

static const TSK_FS_TYPE_ENUM kHfsType = TSK_FS_TYPE_HFS_DETECT;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64)
        return 0;

    // Anchor: identical byte->image mapping as the reference harness.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Open specifically as HFS so we exercise the touched region directly
    // rather than letting autodetect pick a different FS.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, kHfsType);
    if (fs == nullptr) {
        img->close(img);
        return 0;
    }

    // ---- Oracle: inum range consistency after hfs_open ----
    // hfs_open stores first_inum/last_inum/root_inum; last_inum is what
    // hfs_find_highest_inum (the direct caller of the vulnerable
    // hfs_cat_traverse) produces. A correct implementation must keep these
    // ordered. A corrupted catalog that still "opens" can leave these
    // inconsistent without tripping ASAN.
    TSK_INUM_T first = fs->first_inum;
    TSK_INUM_T last = fs->last_inum;
    TSK_INUM_T root = fs->root_inum;

    if (last < first) {
        fprintf(stderr,
            "[oracle:hfs_inum_range] last_inum(%" PRIuINUM
            ") < first_inum(%" PRIuINUM ")\n", last, first);
        std::abort();
    }
    if (root != 0 && (root < first || root > last)) {
        // root_inum out of the declared metadata-address range implies the
        // highest-inum computation (catalog traversal) disagreed with the
        // volume header; a sign of the same traversal going astray.
        fprintf(stderr,
            "[oracle:hfs_root_range] root_inum(%" PRIuINUM
            ") outside [first=%" PRIuINUM ", last=%" PRIuINUM "]\n",
            root, first, last);
        std::abort();
    }

    // ---- Different call path into the vulnerable traversal ----
    // Drive hfs_dir_open_meta -> hfs_cat_get_record_offset ->
    // hfs_cat_traverse by opening directories, a sibling caller of the
    // same code the reported crash sits in. This gives a distinct stack to
    // any fault reached through index-node record parsing.
    //
    // Walk a handful of candidate inums derived from the fuzzed input so
    // mutations steer which directory records are parsed, not just the root.
    {
        // Use some input bytes to pick directory inums to open, bounded to
        // the fs's declared inum range so we stay on valid-ish code paths
        // but still cover corner records in the catalog B-tree.
        TSK_INUM_T candidates[4];
        candidates[0] = root;
        candidates[1] = first;
        candidates[2] = last;

        // One attacker-controlled inum from the tail of the buffer.
        TSK_INUM_T picked = 0;
        for (int i = 0; i < 8 && (size_t)i < size; ++i) {
            picked = (picked << 8) | (TSK_INUM_T)data[size - 1 - i];
        }
        if (last >= first && (last - first) > 0) {
            candidates[3] = first + (picked % (last - first + 1));
        } else {
            candidates[3] = root;
        }

        for (int i = 0; i < 4; ++i) {
            TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, candidates[i]);
            if (dir != nullptr) {
                size_t n = tsk_fs_dir_getsize(dir);
                // Bound iteration so a huge/corrupt count can't hang us,
                // but still touch many catalog records.
                if (n > 4096) n = 4096;
                for (size_t j = 0; j < n; ++j) {
                    TSK_FS_FILE *ff = tsk_fs_dir_get(dir, j);
                    if (ff != nullptr) {
                        tsk_fs_file_close(ff);
                    }
                }
                tsk_fs_dir_close(dir);
            } else {
                tsk_error_reset();
            }
        }
    }

    // Also exercise metadata open for the root directly, another route into
    // catalog record resolution.
    {
        TSK_FS_FILE *rf = tsk_fs_file_open_meta(fs, nullptr, root);
        if (rf != nullptr) {
            int nattr = tsk_fs_file_attr_getsize(rf);
            for (int a = 0; a < nattr; ++a) {
                (void) tsk_fs_file_attr_get_idx(rf, a);
            }
            tsk_fs_file_close(rf);
        } else {
            tsk_error_reset();
        }
    }

    fs->close(fs);
    img->close(img);
    return 0;
}