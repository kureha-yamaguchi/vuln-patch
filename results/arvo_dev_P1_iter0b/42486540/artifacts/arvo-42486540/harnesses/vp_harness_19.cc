// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report): hfs_cat_traverse allocates a node
// buffer of size `nodesize = catalog_header.nodesize` (hfs.c:731) and then
// indexes into it with offsets derived from the on-disk node contents
// (record offsets, key lengths) WITHOUT validating that those derived
// offsets stay inside the allocated `nodesize` bytes. The read of size 1
// at hfs.c:839 is one such unvalidated index. Any code path that walks the
// catalog B-tree therefore trusts the same unchecked relationship between
// nodesize and the record/key offsets stored in each node.
//
// The already-walked path reaches hfs_cat_traverse via
//   hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
// This harness keeps the SAME input shape (raw image bytes, same mem_open
// mapping the reference harness uses so the PoC remains a valid seed) but
// drives the parsed filesystem through a DIFFERENT entry into the same
// region: the directory-walk / catalog-lookup paths
//   tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse
//   tsk_fs_file_open_meta -> ... -> hfs_cat_get_record_offset -> hfs_cat_traverse
// so the innermost fault, if any, arrives on a different stack than the
// hfs_find_highest_inum one already recorded.
//
// It ALSO adds a cross-checking oracle: hfs_open (which runs
// hfs_find_highest_inum internally) publishes fs->last_inum. Any inode we
// successfully open via the public meta API must have an address within
// [first_inum, last_inum]; a successfully opened meta whose reported addr
// falls outside that advertised range means the "highest inum" the catalog
// traversal computed is inconsistent with what the catalog actually serves
// -- a logic violation no sanitizer flags.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16)
    return 0;

  // Same bytes-to-API mapping as the reference harness: the whole buffer is
  // the raw disk image. This keeps the recorded PoC a valid seed.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Enter the region through the same opener the original bug used, but then
  // diverge into the catalog-walk entry points rather than fls.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs == nullptr) {
    img->close(img);
    return 0;
  }

  // ---- Oracle setup: capture the inum range hfs_open advertised. ----
  TSK_INUM_T first_inum = fs->first_inum;
  TSK_INUM_T last_inum = fs->last_inum;   // derived from hfs_find_highest_inum
  TSK_INUM_T root_inum = fs->root_inum;

  // Sanity relation any correct FS must satisfy: first <= root <= last.
  if (!(first_inum <= root_inum && root_inum <= last_inum)) {
    fprintf(stderr,
            "[oracle:inum-range] advertised range inconsistent: "
            "first=%" PRIuINUM " root=%" PRIuINUM " last=%" PRIuINUM "\n",
            first_inum, root_inum, last_inum);
    std::abort();
  }

  // ---- Path A: open the root directory via the meta API. ----
  // tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse.
  // This is a different entry into hfs_cat_traverse than
  // hfs_find_highest_inum, so any overflow here lands on a new stack.
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, root_inum);
  if (dir != nullptr) {
    size_t n = tsk_fs_dir_getsize(dir);
    // Bound the walk so we don't time out on huge/corrupt directory counts.
    if (n > 4096)
      n = 4096;
    for (size_t i = 0; i < n; ++i) {
      TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
      if (f == nullptr)
        continue;

      // Oracle: any entry the catalog actually served must have a metadata
      // address within the range hfs_find_highest_inum computed. If the
      // catalog yields a CNID beyond last_inum, the "highest inum" walk and
      // the directory walk disagree about the same B-tree.
      if (f->meta != nullptr) {
        TSK_INUM_T a = f->meta->addr;
        if (a < first_inum || a > last_inum) {
          fprintf(stderr,
                  "[oracle:cnid-out-of-range] dir entry addr %" PRIuINUM
                  " outside advertised [%" PRIuINUM ", %" PRIuINUM "]\n",
                  a, first_inum, last_inum);
          std::abort();
        }
      }
      tsk_fs_file_close(f);
    }
    tsk_fs_dir_close(dir);
  }

  // ---- Path B: drive the catalog lookup via tsk_fs_file_open_meta on a
  // handful of inum values carved from the fuzz input. This reaches
  // hfs_cat_get_record_offset -> hfs_cat_traverse, yet another entry into the
  // unvalidated-offset region. ----
  //
  // Carve a few candidate inums from the trailing input bytes so mutation of
  // the PoC can steer which catalog records get resolved.
  size_t off = size >= 8 ? size - 8 : 0;
  uint64_t raw = 0;
  for (int i = 0; i < 8 && (off + i) < size; ++i)
    raw = (raw << 8) | data[off + i];

  // Try the advertised root/last, plus a fuzz-chosen value clamped into a
  // plausible neighbourhood of the advertised range.
  TSK_INUM_T candidates[4];
  candidates[0] = root_inum;
  candidates[1] = last_inum;
  candidates[2] = first_inum;
  {
    // Map the raw bytes to somewhere near the advertised range so the lookup
    // actually exercises B-tree descent rather than the fast "too large"
    // rejection in hfs_cat_traverse.
    TSK_INUM_T span = (last_inum >= first_inum) ? (last_inum - first_inum + 1)
                                                : 1;
    candidates[3] = first_inum + (TSK_INUM_T)(raw % (span == 0 ? 1 : span));
  }

  for (int i = 0; i < 4; ++i) {
    TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, candidates[i]);
    if (mf != nullptr) {
      // Oracle again: a successfully opened meta whose addr exceeds the
      // advertised highest inum reveals the same disagreement from the
      // file-open path.
      if (mf->meta != nullptr) {
        TSK_INUM_T a = mf->meta->addr;
        if (a < first_inum || a > last_inum) {
          fprintf(stderr,
                  "[oracle:meta-out-of-range] opened meta addr %" PRIuINUM
                  " outside advertised [%" PRIuINUM ", %" PRIuINUM "]\n",
                  a, first_inum, last_inum);
          std::abort();
        }
      }
      tsk_fs_file_close(mf);
    }
  }

  fs->close(fs);
  img->close(img);
  return 0;
}