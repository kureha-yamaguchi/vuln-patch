// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report):
//   hfs_cat_traverse() allocates `node` of size `nodesize` (taken from the
//   catalog B-tree header: hfs->catalog_header.nodesize) and then walks the
//   records in each node by reading little 16-bit offsets stored at the TAIL
//   of the node: &node[nodesize - (rec + 1) * 2].  The record offsets are then
//   used to index into `node`.  The sanity check in the vulnerable code is
//   `if (rec_off > nodesize)` which is off-by-one (should be >=) and, worse,
//   it does not account for the size of the key/record that will be read AT
//   rec_off.  So a crafted catalog header that makes `nodesize` small, or a
//   node whose record-offset table points just inside the buffer but whose
//   record then runs past the end, produces a 1-byte (and larger) READ past
//   the `tsk_malloc(nodesize)` allocation -- exactly the reported overflow.
//
// The reference harness only drives tsk_fs_fls() after a successful open; the
// crash, however, happens DURING hfs_open() (via hfs_find_highest_inum ->
// hfs_cat_traverse), i.e. before fls ever runs and only on a *successful*
// return.  To probe the same region along paths the reference harness does
// not exercise, this harness:
//
//   1) ANCHOR: feeds (data,size) to tsk_fs_open_img the exact same way
//      (mem_open + tsk_fs_open_img), which is what reaches hfs_cat_traverse.
//      We force the HFS detect type so the HFS opener is always tried, and we
//      also try full auto-detect so the sibling fs openers are exercised.
//
//   2) EXPLORE: on a successful open we drive hfs_dir_open_meta (another
//      caller of hfs_cat_traverse, via hfs_cat_get_record_offset) by opening
//      directories through the public tsk_fs_dir_open_meta API at several
//      inode numbers derived from the fuzz input, and we re-walk the catalog
//      through tsk_fs_file_open_meta.  These are additional, independent entry
//      points into the same B-tree traversal code.
//
//   3) ORACLE: the catalog node offset-table logic has an invariant that is
//      true for ANY correct implementation and is not checked by ASan on a
//      non-crashing run: the number of nodes the volume header claims and the
//      block/node geometry must be self-consistent.  We cannot read HFS
//      internals from the public API, but we CAN assert a metamorphic
//      relation: opening the SAME image twice must yield the same root_inum /
//      first_inum / last_inum.  A fix that merely papers over the overflow by
//      clamping offsets could silently change which records are visited and
//      thus desynchronise repeated opens.  A genuine divergence is reported
//      via the oracle protocol.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

static void try_hfs(TSK_IMG_INFO *img, TSK_OFF_T offset,
                    const uint8_t *data, size_t size) {
  // Open as HFS specifically -- this routes straight through
  // hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, offset, TSK_FS_TYPE_HFS_DETECT);
  if (fs == nullptr)
    return;

  // Snapshot geometry values that depend on a successful catalog traversal.
  TSK_INUM_T root1 = fs->root_inum;
  TSK_INUM_T first1 = fs->first_inum;
  TSK_INUM_T last1 = fs->last_inum;

  // EXPLORE: drive hfs_dir_open_meta (sibling caller of hfs_cat_traverse)
  // via the public dir-open API at a handful of inode numbers derived from
  // the fuzz bytes.  This re-enters the B-tree record-offset parsing through
  // hfs_cat_get_record_offset, a path the reference harness never isolates.
  {
    TSK_INUM_T candidates[4];
    candidates[0] = fs->root_inum;
    candidates[1] = fs->first_inum;
    candidates[2] = fs->last_inum;
    // A fuzz-controlled inum to push boundary values into the traversal.
    uint64_t pick = 0;
    size_t n = size < 8 ? size : 8;
    for (size_t i = 0; i < n; ++i)
      pick = (pick << 8) | data[i];
    candidates[3] = (TSK_INUM_T)pick;

    for (int i = 0; i < 4; ++i) {
      TSK_INUM_T addr = candidates[i];
      if (addr < fs->first_inum || addr > fs->last_inum)
        continue;

      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
      if (dir != nullptr) {
        size_t cnt = tsk_fs_dir_getsize(dir);
        // Touch each entry; this forces the directory records to be read,
        // exercising the same node/offset decoding.
        for (size_t j = 0; j < cnt; ++j) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, j);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }

      // Also exercise the metadata open path.
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, addr);
      if (mf != nullptr)
        tsk_fs_file_close(mf);
    }
  }

  // Finally, do what the reference harness does (recursive fls) so this path
  // is also covered deeper than open-time.
  tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
             TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

  fs->close(fs);

  // --- METAMORPHIC ORACLE ---------------------------------------------------
  // Re-open the exact same image/offset as the exact same type.  The catalog
  // traversal that computes last_inum (highest CNID) is deterministic for a
  // correct implementation: identical bytes must yield identical geometry.
  // If a fix clamps/skips records inconsistently (e.g. depending on prior
  // error state), repeated opens can diverge without ASan noticing.
  {
    TSK_IMG_INFO *img2 = mem_open(data, size);
    if (img2 != nullptr) {
      TSK_FS_INFO *fs2 =
          tsk_fs_open_img(img2, offset, TSK_FS_TYPE_HFS_DETECT);
      if (fs2 != nullptr) {
        TSK_INUM_T root2 = fs2->root_inum;
        TSK_INUM_T first2 = fs2->first_inum;
        TSK_INUM_T last2 = fs2->last_inum;
        if (root1 != root2 || first1 != first2 || last1 != last2) {
          fprintf(stderr,
                  "[oracle:hfs_open_determinism] repeated open of identical "
                  "image diverged: root %llu vs %llu, first %llu vs %llu, "
                  "last %llu vs %llu\n",
                  (unsigned long long)root1, (unsigned long long)root2,
                  (unsigned long long)first1, (unsigned long long)first2,
                  (unsigned long long)last1, (unsigned long long)last2);
          std::abort();
        }
        fs2->close(fs2);
      }
      img2->close(img2);
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ANCHOR: identical bytes-to-API mapping as the reference harness.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Primary probe: force the HFS opener and drive the extra entry points.
  try_hfs(img, 0, data, size);

  // EXPLORE sibling path: auto-detect at offset 0.  This runs every fs
  // opener (including hfs_open with test=1), exercising hfs_cat_traverse
  // through the detection path too.
  {
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
      tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                 TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
      fs->close(fs);
    }
  }

  // EXPLORE sibling path: use a few bytes to vary the open offset so the
  // HFS-wrapper re-open branch (hfs_open -> hfs_open recursion) and
  // odd-offset catalog geometry get mutated by the fuzzer.
  if (size >= 2) {
    TSK_OFF_T off = (TSK_OFF_T)(((unsigned)data[0] << 8 | data[1]) & 0x1fff);
    if (off > 0 && (size_t)off < size) {
      try_hfs(img, off, data, size);
    }
  }

  img->close(img);
  return 0;
}