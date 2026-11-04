#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// We deliberately avoid internal HFS structs (HFS_INFO, hfs_btree_node) since
// those are not in the public headers. Instead we explore the SAME parsed state
// through DIFFERENT public entry points and call sequences, and add a tagged
// metamorphic oracle around hfs_open's determinism.

// ---------------------------------------------------------------------------
// Oracle: hfs_open (and tsk_fs_open_img as a whole) must be a pure function of
// the image bytes + offset + ftype. Opening the SAME image twice, in sequence,
// must yield consistent results: either both succeed or both fail, and on
// success the derived invariants (block size, inum range) must agree. A fix
// that merely papered over the heap-overflow by leaving the structure in an
// inconsistent intermediate state could make a second open diverge.
// ---------------------------------------------------------------------------

static int open_and_summarize(const uint8_t *data, size_t size,
                              TSK_FS_TYPE_ENUM ftype,
                              TSK_DADDR_T *out_first_inum,
                              TSK_DADDR_T *out_last_inum,
                              unsigned int *out_block_size,
                              int *out_opened) {
  *out_opened = 0;
  *out_first_inum = 0;
  *out_last_inum = 0;
  *out_block_size = 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, ftype);
  if (fs != nullptr) {
    *out_opened = 1;
    *out_first_inum = fs->first_inum;
    *out_last_inum = fs->last_inum;
    *out_block_size = fs->block_size;

    // Exercise the directory-open path, a sibling route into the catalog
    // B-tree traversal (hfs_dir_open_meta -> hfs_cat_traverse family), which
    // the original reference harness reached only indirectly via fls.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Walk a bounded number of entries to drive metadata lookups.
      size_t limit = n < 64 ? n : 64;
      for (size_t i = 0; i < limit; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // Also try opening the root as a file meta, another route into catalog
    // lookups.
    TSK_FS_FILE *rf = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
    if (rf != nullptr)
      tsk_fs_file_close(rf);

    fs->close(fs);
  }

  img->close(img);
  return 1;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ----- EXPLORE BEFORE ANCHOR -----------------------------------------
  // First, drive the same bytes through a DIFFERENT fs opener family in
  // detection mode. This exercises the autodetect loop inside
  // tsk_fs_open_img_decrypt (iterating every *_open) with the PoC shape,
  // so coverage of sibling parsers precedes the anchored HFS crash.
  {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img != nullptr) {
      TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
      if (fs != nullptr)
        fs->close(fs);
      img->close(img);
    }
  }

  // ----- ANCHOR + METAMORPHIC ORACLE -----------------------------------
  // Open the SAME image twice as HFS and compare derived invariants.
  TSK_DADDR_T first1 = 0, last1 = 0, first2 = 0, last2 = 0;
  unsigned int bs1 = 0, bs2 = 0;
  int opened1 = 0, opened2 = 0;

  open_and_summarize(data, size, TSK_FS_TYPE_HFS_DETECT,
                     &first1, &last1, &bs1, &opened1);
  open_and_summarize(data, size, TSK_FS_TYPE_HFS_DETECT,
                     &first2, &last2, &bs2, &opened2);

  // Only compare when both attempts reached a successful open; a rejected
  // image gives no obligation.
  if (opened1 && opened2) {
    if (first1 != first2 || last1 != last2 || bs1 != bs2) {
      fprintf(stderr,
              "[oracle:hfs_open_nondeterministic] "
              "two opens of identical image disagree: "
              "first(%llu vs %llu) last(%llu vs %llu) blocksize(%u vs %u)\n",
              (unsigned long long) first1, (unsigned long long) first2,
              (unsigned long long) last1, (unsigned long long) last2,
              bs1, bs2);
      std::abort();
    }

    // Structural invariant any correct fs must satisfy: first_inum must not
    // exceed last_inum. hfs_find_highest_inum computes last_inum via the
    // catalog traversal that is the root cause here; a corrupt traversal that
    // produced a bogus "highest inum" could violate this without ASan firing.
    if (first1 > last1) {
      fprintf(stderr,
              "[oracle:hfs_inum_range] first_inum(%llu) > last_inum(%llu)\n",
              (unsigned long long) first1, (unsigned long long) last1);
      std::abort();
    }
  }

  return 0;
}