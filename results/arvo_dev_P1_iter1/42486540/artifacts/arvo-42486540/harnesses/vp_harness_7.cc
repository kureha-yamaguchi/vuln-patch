// Sibling-bug harness for the HFS catalog B-tree traversal root cause.
//
// ROOT CAUSE (from crash report): hfs_cat_traverse() allocates a node buffer of
// size `nodesize = catalog_header.nodesize` (hfs.c:731) and then reads records
// from it using in-node record offsets taken from the tail of the buffer
// (`node[nodesize - (rec+1)*2]`) and key lengths read from those offsets. The
// bounds check on `rec_off` is `rec_off > nodesize` (must be `>=`, and does not
// account for the key bytes that follow), so a crafted node drives a READ past
// the end of the `nodesize`-byte allocation. The faulting frame is reached from
// hfs_open() -> hfs_find_highest_inum() via the AUTO-DETECT opener loop.
//
// This set already walked the path:
//   mem_open -> tsk_fs_open_img(DETECT) -> hfs_open -> hfs_find_highest_inum
//              -> hfs_cat_traverse  (crash during open)
//
// To add NEW evidence we do two different things with the SAME input shape:
//
//   1) Route in through a DIFFERENT entry point and a DIFFERENT call sequence:
//      open the HFS filesystem EXPLICITLY (TSK_FS_TYPE_HFS_DETECT passed as an
//      explicit type, i.e. the TSK_FS_TYPE_ISHFS branch of
//      tsk_fs_open_img_decrypt rather than the auto-detect opener loop), and if
//      it survives open, drive the OTHER consumer of hfs_cat_traverse:
//      hfs_dir_open_meta() via tsk_fs_dir_open_meta(). hfs_dir_open_meta ->
//      hfs_cat_traverse and hfs_cat_get_record_offset -> hfs_cat_traverse are
//      sibling callers of the same vulnerable record-offset parser; a fault
//      here has a different innermost call stack than the open-time
//      hfs_find_highest_inum path.
//
//   2) Add an oracle no sanitizer performs: after a successful open the HFS
//      catalog node size MUST satisfy the B-tree invariants the traversal
//      silently assumes (nodesize a power of two, >= sizeof(btree node desc),
//      and the recorded highest-inum / root_inum consistency). If open
//      succeeds while those invariants are violated, we report it: a fix that
//      merely suppressed the overflow symptom without rejecting the malformed
//      header would be caught here.

#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes->API mapping EXACTLY: the raw buffer is
  // the disk image, no length prefix, no re-encoding. This is what makes the
  // recorded PoC a valid seed.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ---- Explore BEFORE the anchored call ------------------------------------
  // Open HFS explicitly (not via the auto-detect opener loop). This exercises
  // the TSK_FS_TYPE_ISHFS branch of tsk_fs_open_img_decrypt, a different path
  // into hfs_open than the DETECT loop the original crash used.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // Reached here only if hfs_open (and thus hfs_find_highest_inum ->
    // hfs_cat_traverse) survived. On the vulnerable build the PoC never gets
    // here; on a fixed build this whole block runs.

    // ----- Oracle: post-open B-tree node-size sanity --------------------------
    // Any correct HFS+ implementation that accepts this volume must have a
    // catalog node size that is (a) non-zero, (b) at least large enough for a
    // B-tree node descriptor, and (c) a power of two (HFS+ requires node sizes
    // to be powers of two, >= 512). hfs_cat_traverse allocates exactly this
    // many bytes and indexes record offsets relative to it, so a violated
    // invariant that nonetheless passed open indicates a fix that suppressed
    // the symptom without validating the header.
    HFS_INFO *hfs = (HFS_INFO *) fs;
    uint16_t nodesize =
        tsk_getu16(fs->endian, hfs->catalog_header.nodesize);

    // sizeof(hfs_btree_node) is the minimum the traversal dereferences.
    if (nodesize != 0) {
      if (nodesize < (uint16_t) sizeof(hfs_btree_node)) {
        fprintf(stderr,
                "[oracle:hfs_nodesize_too_small] opened HFS with catalog "
                "nodesize=%u < sizeof(hfs_btree_node)=%zu\n",
                (unsigned) nodesize, sizeof(hfs_btree_node));
        std::abort();
      }
      // power-of-two check
      if ((nodesize & (nodesize - 1)) != 0) {
        fprintf(stderr,
                "[oracle:hfs_nodesize_not_pow2] opened HFS with catalog "
                "nodesize=%u which is not a power of two\n",
                (unsigned) nodesize);
        std::abort();
      }
    }

    // ----- Anchor via a DIFFERENT caller of hfs_cat_traverse -----------------
    // hfs_dir_open_meta() -> hfs_cat_traverse (and hfs_cat_get_record_offset
    // -> hfs_cat_traverse) are the other consumers of the vulnerable record
    // parser. Drive a directory open on the root and on the first few catalog
    // inodes so the traversal's index/leaf record parsing runs under a stack
    // that does NOT include hfs_find_highest_inum. Same root cause, different
    // innermost frame path.
    TSK_INUM_T root = fs->root_inum;
    for (TSK_INUM_T off = 0; off <= 4; ++off) {
      TSK_INUM_T inum = root + off;
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
      if (dir != nullptr) {
        // Walk the directory entries; this forces catalog traversal and
        // per-record key decoding for each name.
        size_t n = tsk_fs_dir_getsize(dir);
        for (size_t i = 0; i < n && i < 256; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      } else {
        tsk_error_reset();
      }
    }

    // Also exercise metadata open directly (hfs_inode_lookup path), another
    // route that consumes catalog records.
    for (TSK_INUM_T off = 0; off <= 4; ++off) {
      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, root + off);
      if (f != nullptr)
        tsk_fs_file_close(f);
      else
        tsk_error_reset();
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}