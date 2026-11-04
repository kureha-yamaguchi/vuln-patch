// Sibling-bug harness for the HFS catalog B-tree traversal root cause.
//
// ROOT CAUSE (from the crash report): hfs_cat_traverse() reads a catalog
// B-tree node into a buffer sized by catalog_header.nodesize, then walks the
// per-record offset array at the TAIL of the node:
//     rec_off = tsk_getu16(endian, &node[nodesize - (rec+1)*2]);
// and dereferences the resulting key WITHOUT fully validating that rec_off
// plus the key material stays inside the node. A corrupted node whose
// num_rec / record-offset array / key length disagree with nodesize drives a
// READ past the malloc(nodesize) buffer -> heap-buffer-overflow at hfs.c:839.
//
// The original crash reaches hfs_cat_traverse through:
//     tsk_fs_open_img -> hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
// (find-highest-inum callback). That path is already covered.
//
// This harness keeps the SAME PoC byte->image mapping (mem_open(data,size),
// same as the reference fls fuzzer), but drives the SAME parsed HFS state
// through a DIFFERENT entry into the exact same region:
//     tsk_fs_dir_open_meta(fs, addr)  ->  hfs_dir_open_meta  ->
//       hfs_cat_get_record_offset -> hfs_cat_traverse
// and also tsk_fs_file_open_meta(fs, NULL, addr) which exercises
// hfs_dir_open_meta / the catalog lookup path for arbitrary CNIDs carved from
// the fuzz input. These are the "called by" edges of hfs_cat_traverse that the
// find-highest-inum path never walks, so the innermost overflow (if it fires
// here) arrives on a DIFFERENT stack -- evidence about whether a fix hardened
// the traversal itself or only the find-highest-inum caller.
//
// In addition, an [oracle] check validates a relation that MUST hold for any
// correct catalog B-tree: tsk_fs_dir_getsize() must not exceed the number of
// entries actually iterable via tsk_fs_dir_get(). A traversal that
// double-counts or returns a bogus size (a non-crashing symptom of the same
// node-field confusion) is caught here where no sanitizer would complain.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // Carve a couple of catalog CNIDs to probe from the first bytes, then let
  // the WHOLE buffer (including these bytes) be the HFS image -- keeping the
  // PoC's bytes->image mapping intact so it remains a valid seed.
  uint32_t probe_a =
      ((uint32_t)data[0]) | ((uint32_t)data[1] << 8) |
      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  uint32_t probe_b =
      ((uint32_t)data[4]) | ((uint32_t)data[5] << 8) |
      ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Open as HFS directly (ISHFS branch) so we exercise hfs_open ->
  // hfs_find_highest_inum (the original region) and then get a live fs to
  // drive the sibling entry points. Using the _DETECT type keeps the same
  // detection/open behaviour the reference harness relied on for HFS.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs == nullptr) {
    img->close(img);
    return 0;
  }

  // --- Sibling entry 1: directory open on the HFS root inum. ---
  // This routes through hfs_dir_open_meta -> hfs_cat_get_record_offset ->
  // hfs_cat_traverse, a different caller of the faulting function.
  {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);

      // [oracle:hfs_dir_count] Every index reported in range by getsize()
      // must yield a retrievable entry. A catalog node whose record count /
      // offset array disagrees with the real node contents can make getsize()
      // over-report; tsk_fs_dir_get() then fails for an "in range" index.
      // That is a silent correctness violation of the same node-field
      // confusion that drives the overflow, invisible to ASan.
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f == nullptr) {
          fprintf(stderr,
                  "[oracle:hfs_dir_count] getsize()=%zu but entry %zu "
                  "is unretrievable (root_inum=%" PRIuINUM ")\n",
                  n, i, fs->root_inum);
          std::abort();
        }
        tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }
  }

  // --- Sibling entry 2: directory/meta open on fuzzer-chosen CNIDs. ---
  // Arbitrary CNIDs push the catalog lookup (hfs_cat_get_record_offset ->
  // hfs_cat_traverse) to search for keys that may live in deliberately
  // malformed index/leaf nodes -- a different search path than the
  // "go to far right" find_highest_inum walk.
  TSK_INUM_T probes[2];
  probes[0] = (TSK_INUM_T)probe_a;
  probes[1] = (TSK_INUM_T)probe_b;

  for (int p = 0; p < 2; ++p) {
    TSK_INUM_T addr = probes[p];
    if (addr < fs->first_inum || addr > fs->last_inum)
      continue;

    // meta-file open: drives tsk_fs_file_open_meta -> hfs file_add_meta,
    // which performs its own catalog record lookup.
    TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, addr);
    if (mf != nullptr)
      tsk_fs_file_close(mf);

    // dir open for the same addr: hfs_dir_open_meta path again, but keyed on
    // an attacker-chosen CNID rather than the root.
    TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs, addr);
    if (d != nullptr) {
      size_t n = tsk_fs_dir_getsize(d);
      // Bound the iteration so we don't spin on a huge bogus size, but still
      // exercise the traversal/record-offset machinery.
      size_t lim = n < 4096 ? n : 4096;
      for (size_t i = 0; i < lim; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(d, i);
        if (f == nullptr) {
          fprintf(stderr,
                  "[oracle:hfs_dir_count] getsize()=%zu but entry %zu "
                  "is unretrievable (addr=%" PRIuINUM ")\n",
                  n, i, addr);
          std::abort();
        }
        tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(d);
    }
  }

  fs->close(fs);
  img->close(img);
  return 0;
}