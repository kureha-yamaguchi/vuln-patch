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

// Read a little of every attribute of a file. For HFS this goes through
// tsk_fs_attr_read on catalog/extents-backed data.
static void drain_attrs(TSK_FS_FILE *file) {
  if (file == nullptr)
    return;
  int nattr = tsk_fs_file_attr_getsize(file);
  if (nattr < 0)
    return;
  if (nattr > 8)
    nattr = 8;
  char buf[512];
  for (int i = 0; i < nattr; ++i) {
    const TSK_FS_ATTR *attr = tsk_fs_file_attr_get_idx(file, i);
    if (attr == nullptr)
      continue;
    ssize_t got = tsk_fs_attr_read(attr, 0, buf, sizeof(buf),
                                   TSK_FS_FILE_READ_FLAG_NONE);
    // Oracle: a read can never return more than was requested.
    if (got > (ssize_t)sizeof(buf)) {
      fprintf(stderr, "[oracle:attr_read_len] got %zd > %zu\n", got,
              sizeof(buf));
      std::abort();
    }
  }
}

// Open a directory by inode. For HFS this goes through hfs_dir_open_meta,
// which runs hfs_cat_traverse over the catalog B-tree.
static void walk_dir(TSK_FS_INFO *fs, TSK_INUM_T inum, int depth) {
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
  if (dir == nullptr) {
    tsk_error_reset();
    return;
  }
  size_t n = tsk_fs_dir_getsize(dir);
  if (n > 64)
    n = 64;
  for (size_t i = 0; i < n; ++i) {
    TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
    if (f == nullptr) {
      tsk_error_reset();
      continue;
    }
    // Oracle: every entry handed back by the dir API must have a name.
    if (f->name == nullptr) {
      fprintf(stderr, "[oracle:dir_entry_noname] idx %zu in inum %llu\n", i,
              (unsigned long long)inum);
      std::abort();
    }
    if (f->meta != nullptr) {
      drain_attrs(f);
      // Recurse into subdirectories so each one gets its own catalog
      // traversal, keyed by a different cnid.
      if (depth < 2 && f->meta->type == TSK_FS_META_TYPE_DIR &&
          f->name->name != nullptr && strcmp(f->name->name, ".") != 0 &&
          strcmp(f->name->name, "..") != 0 && f->meta->addr != inum) {
        walk_dir(fs, f->meta->addr, depth + 1);
      }
    }
    tsk_fs_file_close(f);
  }
  tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // Pick an extra inode from the trailing bytes. The image bytes themselves
  // are passed unchanged.
  uint32_t sel = (uint32_t)data[size - 1] | ((uint32_t)data[size - 2] << 8) |
                 ((uint32_t)data[size - 3] << 16) |
                 ((uint32_t)data[size - 4] << 24);

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Open through the decrypt entry point (empty password) rather than
  // tsk_fs_open_img. Same bytes-to-API mapping as the reference harness.
  TSK_FS_INFO *fs = tsk_fs_open_img_decrypt(img, 0, FSTYPE, "");
  if (fs != nullptr) {
    // Root directory: hfs_dir_open_meta -> hfs_cat_traverse.
    walk_dir(fs, fs->root_inum, 0);

    // Fuzzer-chosen cnid across the whole range, so the traversal callback
    // matches different records and nodes.
    TSK_INUM_T span = fs->last_inum >= fs->first_inum
                          ? (fs->last_inum - fs->first_inum + 1)
                          : 1;
    TSK_INUM_T pick = fs->first_inum + (TSK_INUM_T)(sel % (span ? span : 1));
    walk_dir(fs, pick, 1);

    // Catalog-backed file lookups (hfs_cat_file_lookup ->
    // hfs_cat_get_record_offset -> hfs_cat_traverse) for the fixed HFS
    // special-file cnids and the fuzzer-chosen one.
    TSK_INUM_T metas[] = {2, 3, 4, 5, 6, 7, pick, (TSK_INUM_T)sel};
    for (size_t i = 0; i < sizeof(metas) / sizeof(metas[0]); ++i) {
      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, metas[i]);
      if (f == nullptr) {
        tsk_error_reset();
        continue;
      }
      drain_attrs(f);
      tsk_fs_file_close(f);
    }

    fs->close(fs);
  } else {
    tsk_error_reset();
  }

  img->close(img);
  return 0;
}