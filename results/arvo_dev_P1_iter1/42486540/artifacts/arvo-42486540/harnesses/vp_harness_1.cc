#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

// Drive the HFS catalog B-tree traversal (hfs_cat_traverse) through every
// public route that reaches it:
//   - hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
//   - tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse
//   - tsk_fs_path2inum / tsk_fs_file_open_meta -> hfs_cat_get_record_offset
//     -> hfs_cat_traverse
// The input bytes are mapped to the image exactly like the reference harness.

static TSK_WALK_RET_ENUM meta_cb(TSK_FS_FILE *fs_file, void *ptr) {
  int *cnt = (int *)ptr;
  if (++(*cnt) > 64)
    return TSK_WALK_STOP;
  if (fs_file && fs_file->meta) {
    volatile TSK_OFF_T s = fs_file->meta->size;
    (void)s;
  }
  return TSK_WALK_CONT;
}

static TSK_WALK_RET_ENUM dir_cb(TSK_FS_FILE *fs_file, const char *path,
                                void *ptr) {
  int *cnt = (int *)ptr;
  if (++(*cnt) > 256)
    return TSK_WALK_STOP;
  if (fs_file && fs_file->name && fs_file->name->name) {
    volatile size_t l = strlen(fs_file->name->name);
    (void)l;
  }
  (void)path;
  return TSK_WALK_CONT;
}

static void explore_fs(TSK_FS_INFO *fs) {
  // 1) Recursive listing (same as reference) -> hfs_dir_open_meta for each dir.
  tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
             TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

  // 2) Directory walk including unallocated entries.
  int dcnt = 0;
  tsk_fs_dir_walk(fs, fs->root_inum,
                  (TSK_FS_DIR_WALK_FLAG_ENUM)(TSK_FS_DIR_WALK_FLAG_RECURSE |
                                              TSK_FS_DIR_WALK_FLAG_ALLOC |
                                              TSK_FS_DIR_WALK_FLAG_UNALLOC),
                  dir_cb, &dcnt);

  // 3) Directly open the root directory meta (-> hfs_dir_open_meta ->
  //    hfs_cat_traverse) and iterate its entries, opening each by meta addr
  //    (-> hfs_cat_get_record_offset -> hfs_cat_traverse).
  TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs, fs->root_inum);
  if (d != nullptr) {
    size_t n = tsk_fs_dir_getsize(d);
    if (n > 512)
      n = 512;
    for (size_t i = 0; i < n; ++i) {
      TSK_FS_FILE *f = tsk_fs_dir_get(d, i);
      if (f == nullptr)
        continue;
      if (f->meta != nullptr) {
        TSK_INUM_T addr = f->meta->addr;
        TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, addr);
        if (mf != nullptr)
          tsk_fs_file_close(mf);
      }
      tsk_fs_file_close(f);
    }
    tsk_fs_dir_close(d);
  }

  // 4) Path resolution -> tsk_fs_path2inum -> hfs_cat_get_record_offset ->
  //    hfs_cat_traverse on a different code path.
  TSK_INUM_T res = 0;
  tsk_fs_path2inum(fs, "/", &res, nullptr);

  // 5) Meta walk across the inode range -> exercises catalog lookups again.
  int mcnt = 0;
  tsk_fs_meta_walk(fs, fs->first_inum, fs->last_inum,
                   (TSK_FS_META_FLAG_ENUM)(TSK_FS_META_FLAG_ALLOC |
                                           TSK_FS_META_FLAG_UNALLOC),
                   meta_cb, &mcnt);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: open explicitly as HFS at offset 0 (matches the crashing path
  // hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse without relying on
  // multi-filesystem autodetection ambiguity).
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs != nullptr) {
    explore_fs(fs);
    fs->close(fs);
  }

  // Explore: let the detector pick, which drives every *_open opener including
  // hfs_open along a different selection path.
  TSK_FS_INFO *fs2 = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs2 != nullptr) {
    explore_fs(fs2);
    fs2->close(fs2);
  }

  img->close(img);
  return 0;
}