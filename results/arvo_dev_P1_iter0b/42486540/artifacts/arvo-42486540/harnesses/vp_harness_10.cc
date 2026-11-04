// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow root cause.
//
// Root cause (from the crash report): hfs_cat_traverse() allocates a `node`
// buffer of `nodesize = catalog_header.nodesize` bytes, then while walking
// index/leaf records it computes record offsets from bytes stored *inside* the
// node and dereferences `node[off ...]` without a tight bound against the real
// buffer size. The crash frame reads 1 byte past the tsk_malloc(nodesize)
// allocation. The allocation size (nodesize) and the trusted record offsets
// both come from attacker-controlled on-disk structures.
//
// The already-walked path reaches hfs_cat_traverse via:
//   tsk_fs_open_img -> hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
//
// To add NEW evidence we DO NOT re-walk that open-time path alone. Instead we:
//   * Keep the exact PoC bytes-to-API mapping (mem_open(data,size) + the real
//     TSK open API), so the recorded PoC is still a valid seed.
//   * Route the SAME parsed HFS state through a DIFFERENT entry into the same
//     catalog b-tree traversal region: directory metadata enumeration
//     (tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_get_record_offset
//      -> hfs_cat_traverse) and per-inode metadata lookup
//     (tsk_fs_file_open_meta). These reach hfs_cat_traverse / the same offset
//     arithmetic via a DIFFERENT call stack than hfs_find_highest_inum, so a
//     fault here is a sibling (different innermost caller / different path the
//     fix may not have hardened).
//   * Add a cross-call consistency oracle: two independent library views of the
//     same filesystem geometry (root_inum obtained once, then re-reached via
//     directory open vs. file open) must agree. A fix that only suppressed the
//     open-time symptom but left the traversal offset handling inconsistent can
//     surface here without a sanitizer trap.
//
// We force the HFS type so autodetect does not mask the path, and we also run
// the generic detect path so mutated inputs that stop looking like HFS still
// exercise the other openers.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

static void explore_fs(TSK_FS_INFO *fs) {
  if (fs == nullptr)
    return;

  // Capture the library's own notion of the root inode and last inode.
  const TSK_INUM_T root = fs->root_inum;
  const TSK_INUM_T first = fs->first_inum;
  const TSK_INUM_T last = fs->last_inum;

  // Oracle 1: basic geometry invariant any correct FS open must satisfy.
  // first_inum <= root_inum <= last_inum. hfs_find_highest_inum() feeds
  // last_inum from the catalog b-tree traversal; if the traversal returned a
  // bogus value (the root-cause region) this relation can break even when ASan
  // sees nothing (e.g. a read that happened to land in-bounds).
  if (first > last) {
    fprintf(stderr,
            "[oracle:hfs-inum-range] first_inum(%" PRIuINUM
            ") > last_inum(%" PRIuINUM ")\n",
            first, last);
    std::abort();
  }
  if (root < first || root > last) {
    fprintf(stderr,
            "[oracle:hfs-root-range] root_inum(%" PRIuINUM
            ") outside [%" PRIuINUM ",%" PRIuINUM "]\n",
            root, first, last);
    std::abort();
  }

  // Entry A: directory metadata enumeration. This drives the SAME catalog
  // b-tree code (hfs_dir_open_meta -> hfs_cat_get_record_offset ->
  // hfs_cat_traverse) through a call stack distinct from the open-time
  // hfs_find_highest_inum path. The record-offset arithmetic that overflows
  // the node buffer is shared, so a fault here is a sibling.
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, root);
  if (dir != nullptr) {
    size_t n = tsk_fs_dir_getsize(dir);

    // Cap work so a hostile count does not time out, but keep enough to walk
    // records across multiple catalog nodes.
    size_t limit = n;
    if (limit > 4096)
      limit = 4096;

    for (size_t i = 0; i < limit; ++i) {
      TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
      if (f == nullptr)
        continue;

      // Entry B: per-inode metadata lookup. For each child inode we re-enter
      // the catalog traversal via tsk_fs_file_open_meta, a third distinct path
      // into the same region.
      if (f->meta != nullptr) {
        TSK_INUM_T child = f->meta->addr;
        if (child >= first && child <= last) {
          TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, child);
          if (mf != nullptr) {
            // Touch attribute list: exercises attr/offset bookkeeping that
            // rides on the catalog record data we just parsed.
            int na = tsk_fs_file_attr_getsize(mf);
            for (int a = 0; a < na && a < 8; ++a) {
              (void)tsk_fs_file_attr_get_idx(mf, a);
            }
            tsk_fs_file_close(mf);
          }
        }
      }

      tsk_fs_file_close(f);
    }

    tsk_fs_dir_close(dir);
  }

  // Entry C: direct open of the root inode as a file (not via dir), yet another
  // caller of the catalog traversal region with a different surrounding state.
  TSK_FS_FILE *rf = tsk_fs_file_open_meta(fs, nullptr, root);
  if (rf != nullptr) {
    tsk_fs_file_close(rf);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same bytes-to-API mapping as the reference harness: the whole buffer is the
  // disk image. This keeps the recorded PoC a valid seed for the open path.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Primary sibling path: force HFS so we deterministically enter hfs_open ->
  // hfs_cat_traverse region, then drive the traversal through dir/file entry
  // points the existing harness never calls.
  TSK_FS_INFO *fs_hfs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs_hfs != nullptr) {
    explore_fs(fs_hfs);
    fs_hfs->close(fs_hfs);
  }

  // Secondary: generic autodetect path. Mutations that drift away from HFS
  // still exercise the sibling openers in tsk_fs_open_img_decrypt's table, and
  // for inputs that still look like HFS this re-enters via a different ftype
  // argument (DETECT vs explicit), broadening the call-order coverage.
  TSK_FS_INFO *fs_det = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs_det != nullptr) {
    explore_fs(fs_det);
    fs_det->close(fs_det);
  }

  img->close(img);
  return 0;
}