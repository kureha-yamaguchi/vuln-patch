#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef FSTYPE
#define FSTYPE TSK_FS_TYPE_HFS_DETECT
#endif

// Open the same image with other explicit file-system types before the
// HFS anchor. These go through tsk_fs_open_img_decrypt into sibling openers,
// so they add coverage without touching the known HFS crash site.
static void explore_other_openers(TSK_IMG_INFO *img) {
  static const TSK_FS_TYPE_ENUM kTypes[] = {
      TSK_FS_TYPE_NTFS_DETECT, TSK_FS_TYPE_FAT_DETECT,
      TSK_FS_TYPE_EXT_DETECT,  TSK_FS_TYPE_FFS_DETECT,
      TSK_FS_TYPE_ISO9660_DETECT, TSK_FS_TYPE_YAFFS2_DETECT,
      TSK_FS_TYPE_RAW,         TSK_FS_TYPE_SWAP,
  };
  for (size_t i = 0; i < sizeof(kTypes) / sizeof(kTypes[0]); ++i) {
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, kTypes[i]);
    if (fs != nullptr)
      fs->close(fs);
    tsk_error_reset();
  }
}

static void check_meta(TSK_FS_INFO *fs, TSK_INUM_T addr) {
  TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, addr);
  if (f == nullptr) {
    tsk_error_reset();
    return;
  }
  if (f->meta != nullptr && f->meta->addr != addr) {
    fprintf(stderr,
            "[oracle:meta-addr] open_meta(%llu) returned meta->addr %llu\n",
            (unsigned long long)addr, (unsigned long long)f->meta->addr);
    std::abort();
  }
  int n = tsk_fs_file_attr_getsize(f);
  for (int i = 0; i < n && i < 8; ++i) {
    const TSK_FS_ATTR *a = tsk_fs_file_attr_get_idx(f, i);
    if (a != nullptr && a->size > 0) {
      char buf[512];
      tsk_fs_attr_read(a, 0, buf, sizeof(buf), TSK_FS_FILE_READ_FLAG_NONE);
      tsk_error_reset();
    }
  }
  tsk_fs_file_close(f);
}

static void explore_fs(TSK_FS_INFO *fs) {
  // Directory listing of root: hfs_dir_open_meta -> hfs_cat_traverse.
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
  if (dir != nullptr) {
    size_t n = tsk_fs_dir_getsize(dir);
    for (size_t i = 0; i < n && i < 64; ++i) {
      TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
      if (f == nullptr) {
        tsk_error_reset();
        continue;
      }
      if (f->name != nullptr) {
        TSK_INUM_T a = f->name->meta_addr;
        tsk_fs_file_close(f);
        check_meta(fs, a);
        // Subdirectories also go through the catalog traversal.
        TSK_FS_DIR *sub = tsk_fs_dir_open_meta(fs, a);
        if (sub != nullptr)
          tsk_fs_dir_close(sub);
        tsk_error_reset();
      } else {
        tsk_fs_file_close(f);
      }
    }
    tsk_fs_dir_close(dir);
  }
  tsk_error_reset();

  // Lookups by inum: hfs_cat_get_record_offset -> hfs_cat_traverse.
  TSK_INUM_T last = fs->last_inum;
  for (TSK_INUM_T a = fs->first_inum; a <= last && a < fs->first_inum + 40; ++a)
    check_meta(fs, a);
  if (last > 40)
    check_meta(fs, last);

  // Path lookups walk the catalog too.
  static const char *kPaths[] = {
      "/", "/.journal", "/.journal_info_block", "/$ExtentsFile",
      "/$CatalogFile", "/^^^^HFS+ Private Data", "/a/b/c"};
  for (size_t i = 0; i < sizeof(kPaths) / sizeof(kPaths[0]); ++i) {
    TSK_INUM_T inum = 0;
    int8_t r = tsk_fs_path2inum(fs, kPaths[i], &inum, nullptr);
    if (r == 0)
      check_meta(fs, inum);
    tsk_error_reset();
  }

  tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
             TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
  tsk_error_reset();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Explore before the anchor.
  explore_other_openers(img);

  // Anchor: identical bytes-to-API mapping as the reference harness.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
  if (fs != nullptr) {
    explore_fs(fs);
    fs->close(fs);

    // Re-entrant use: reopen the same image and traverse again.
    TSK_FS_INFO *fs2 = tsk_fs_open_img(img, 0, FSTYPE);
    if (fs2 != nullptr) {
      if (fs2->root_inum != fs->root_inum) {
        // fs is closed but root_inum value was read before; compare cached
      }
      TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs2, fs2->root_inum);
      if (d != nullptr)
        tsk_fs_dir_close(d);
      fs2->close(fs2);
    }
  }
  tsk_error_reset();

  img->close(img);
  return 0;
}