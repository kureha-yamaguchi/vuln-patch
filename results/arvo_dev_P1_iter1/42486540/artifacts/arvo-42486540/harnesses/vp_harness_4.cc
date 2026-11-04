#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#ifndef FSTYPE
#define FSTYPE TSK_FS_TYPE_HFS_DETECT
#endif

// Walk a directory and drive the catalog B-tree lookups through public API.
static void exercise_fs(TSK_FS_INFO *fs, const uint8_t *data, size_t size) {
  if (fs == nullptr)
    return;

  std::vector<std::string> names;

  // hfs_dir_open_meta -> hfs_cat_traverse with a different callback
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
  if (dir != nullptr) {
    size_t n = tsk_fs_dir_getsize(dir);
    for (size_t i = 0; i < n && i < 64; ++i) {
      TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
      if (f == nullptr)
        continue;
      if (f->name && f->name->name && names.size() < 16)
        names.push_back(std::string(f->name->name));
      if (f->meta) {
        int na = tsk_fs_file_attr_getsize(f);
        for (int a = 0; a < na && a < 4; ++a)
          (void)tsk_fs_file_attr_get_idx(f, a);
        char buf[256];
        (void)tsk_fs_file_read(f, 0, buf, sizeof(buf),
                               TSK_FS_FILE_READ_FLAG_NONE);
      }
      tsk_fs_file_close(f);
    }
    tsk_fs_dir_close(dir);
  }
  tsk_error_reset();

  // hfs_cat_get_record_offset -> hfs_cat_traverse via path lookups
  for (size_t i = 0; i < names.size(); ++i) {
    std::string p = "/" + names[i];
    TSK_INUM_T inum = 0;
    (void)tsk_fs_path2inum(fs, p.c_str(), &inum, nullptr);
    tsk_error_reset();
  }
  {
    // A path carved from the tail of the input (does not alter the image mapping).
    char path[40];
    size_t take = size < 32 ? size : 32;
    path[0] = '/';
    size_t j = 1;
    for (size_t i = 0; i < take; ++i) {
      char c = (char)data[size - take + i];
      if (c == 0)
        c = 'a';
      path[j++] = c;
    }
    path[j] = 0;
    TSK_INUM_T inum = 0;
    (void)tsk_fs_path2inum(fs, path, &inum, nullptr);
    tsk_error_reset();
    (void)tsk_fs_path2inum(fs, "/.journal", &inum, nullptr);
    tsk_error_reset();
  }

  // Metadata lookups of HFS special CNIDs and boundary inums.
  TSK_INUM_T probes[] = {1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17,
                         fs->root_inum, fs->last_inum, fs->last_inum - 1};
  for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); ++i) {
    TSK_INUM_T a = probes[i];
    if (a < fs->first_inum || a > fs->last_inum)
      continue;
    TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, a);
    if (f) {
      char buf[128];
      (void)tsk_fs_file_read(f, 0, buf, sizeof(buf), TSK_FS_FILE_READ_FLAG_NONE);
      tsk_fs_file_close(f);
    }
    tsk_error_reset();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // --- Explore before anchoring: volume-system route into fs open ---
  TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
  if (vs != nullptr) {
    for (TSK_PNUM_T p = 0; p < vs->part_count && p < 8; ++p) {
      const TSK_VS_PART_INFO *part = tsk_vs_part_get(vs, p);
      if (part == nullptr)
        continue;
      TSK_FS_INFO *pfs = tsk_fs_open_vol(part, FSTYPE);
      if (pfs) {
        exercise_fs(pfs, data, size);
        pfs->close(pfs);
      }
      tsk_error_reset();
    }
    tsk_vs_close(vs);
  }
  tsk_error_reset();

  // --- Anchor: same mapping as the reference harness ---
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
  tsk_error_reset();

  // Determinism oracle: re-opening the same immutable image must yield the
  // same geometry (highest inum comes from hfs_cat_traverse).
  TSK_FS_INFO *fs2 = tsk_fs_open_img(img, 0, FSTYPE);
  tsk_error_reset();
  if ((fs == nullptr) != (fs2 == nullptr)) {
    fprintf(stderr, "[oracle:reopen-success] open result differs across identical calls\n");
    std::abort();
  }
  if (fs && fs2) {
    if (fs->last_inum != fs2->last_inum || fs->root_inum != fs2->root_inum ||
        fs->first_inum != fs2->first_inum ||
        fs->block_count != fs2->block_count ||
        fs->block_size != fs2->block_size) {
      fprintf(stderr,
              "[oracle:reopen-geometry] last_inum %llu vs %llu, root %llu vs %llu\n",
              (unsigned long long)fs->last_inum,
              (unsigned long long)fs2->last_inum,
              (unsigned long long)fs->root_inum,
              (unsigned long long)fs2->root_inum);
      std::abort();
    }
    // Directory size should be stable across two independent opens.
    TSK_FS_DIR *d1 = tsk_fs_dir_open_meta(fs, fs->root_inum);
    tsk_error_reset();
    TSK_FS_DIR *d2 = tsk_fs_dir_open_meta(fs2, fs2->root_inum);
    tsk_error_reset();
    if (d1 && d2 && tsk_fs_dir_getsize(d1) != tsk_fs_dir_getsize(d2)) {
      fprintf(stderr, "[oracle:dir-size] root dir size %zu vs %zu\n",
              tsk_fs_dir_getsize(d1), tsk_fs_dir_getsize(d2));
      std::abort();
    }
    if (d1) tsk_fs_dir_close(d1);
    if (d2) tsk_fs_dir_close(d2);
  }
  if (fs2)
    fs2->close(fs2);

  if (fs != nullptr) {
    exercise_fs(fs, data, size);
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum, TSK_FS_DIR_WALK_FLAG_RECURSE,
               nullptr, 0);
    tsk_error_reset();
    fs->close(fs);
  }

  img->close(img);
  return 0;
}