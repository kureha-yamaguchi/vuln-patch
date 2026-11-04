#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef FSTYPE
#define FSTYPE TSK_FS_TYPE_HFS
#endif

static bool is_dot(const char *s) {
  if (s == nullptr) return false;
  return (s[0] == '.' && s[1] == '\0') ||
         (s[0] == '.' && s[1] == '.' && s[2] == '\0');
}

static void touch_file(TSK_FS_FILE *f) {
  if (f == nullptr || f->meta == nullptr) return;
  int na = tsk_fs_file_attr_getsize(f);
  if (na > 8) na = 8;
  for (int a = 0; a < na; ++a) {
    const TSK_FS_ATTR *attr = tsk_fs_file_attr_get_idx(f, a);
    (void)attr;
  }
  char buf[128];
  ssize_t r = tsk_fs_file_read(f, 0, buf, sizeof(buf),
                               TSK_FS_FILE_READ_FLAG_NONE);
  (void)r;
  tsk_error_reset();
}

static void walk_dir(TSK_FS_INFO *fs, TSK_INUM_T inum, int depth,
                     int *budget) {
  if (depth > 4 || *budget <= 0) return;
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
  if (dir == nullptr) {
    tsk_error_reset();
    return;
  }
  size_t n = tsk_fs_dir_getsize(dir);
  for (size_t i = 0; i < n && *budget > 0; ++i) {
    (*budget)--;
    TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
    if (f == nullptr) {
      tsk_error_reset();
      continue;
    }
    bool dot = (f->name != nullptr) && is_dot(f->name->name);
    if (!dot) {
      touch_file(f);
      if (f->meta != nullptr && f->meta->type == TSK_FS_META_TYPE_DIR &&
          f->name != nullptr && f->name->meta_addr != inum) {
        walk_dir(fs, f->name->meta_addr, depth + 1, budget);
      }
    }
    tsk_fs_file_close(f);
  }
  tsk_fs_dir_close(dir);
}

static void probe_inum(TSK_FS_INFO *fs, TSK_INUM_T inum) {
  TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, inum);
  if (f == nullptr) {
    tsk_error_reset();
    return;
  }
  touch_file(f);
  tsk_fs_file_close(f);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr) return 0;

  // ---- Explore before the anchor: other openers on the same bytes ----
  {
    const TSK_FS_TYPE_ENUM others[] = {
        TSK_FS_TYPE_NTFS_DETECT, TSK_FS_TYPE_FAT_DETECT,
        TSK_FS_TYPE_EXT_DETECT,  TSK_FS_TYPE_FFS_DETECT,
        TSK_FS_TYPE_ISO9660_DETECT, TSK_FS_TYPE_YAFFS2_DETECT,
        TSK_FS_TYPE_RAW, TSK_FS_TYPE_SWAP};
    for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); ++i) {
      TSK_FS_INFO *o = tsk_fs_open_img(img, 0, others[i]);
      if (o != nullptr) {
        probe_inum(o, o->root_inum);
        o->close(o);
      }
      tsk_error_reset();
    }
  }

  // Volume-system route into tsk_fs_open_vol_decrypt.
  {
    TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
    if (vs != nullptr) {
      TSK_PNUM_T np = vs->part_count;
      if (np > 4) np = 4;
      for (TSK_PNUM_T p = 0; p < np; ++p) {
        const TSK_VS_PART_INFO *part = tsk_vs_part_get(vs, p);
        if (part == nullptr) continue;
        TSK_FS_INFO *pf = tsk_fs_open_vol(part, FSTYPE);
        if (pf != nullptr) {
          probe_inum(pf, pf->root_inum);
          pf->close(pf);
        }
        tsk_error_reset();
      }
      tsk_vs_close(vs);
    }
    tsk_error_reset();
  }

  // ---- Anchor: same mapping as reference harness ----
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
  if (fs != nullptr) {
    // Determinism oracle: a second open of identical bytes must agree.
    TSK_FS_INFO *fs2 = tsk_fs_open_img(img, 0, FSTYPE);
    if (fs2 != nullptr) {
      if (fs2->last_inum != fs->last_inum ||
          fs2->root_inum != fs->root_inum ||
          fs2->block_count != fs->block_count ||
          fs2->inum_count != fs->inum_count) {
        fprintf(stderr,
                "[oracle:hfs-open-nondeterministic] last_inum %llu vs %llu "
                "root %llu vs %llu\n",
                (unsigned long long)fs->last_inum,
                (unsigned long long)fs2->last_inum,
                (unsigned long long)fs->root_inum,
                (unsigned long long)fs2->root_inum);
        std::abort();
      }
      fs2->close(fs2);
    }
    tsk_error_reset();

    // Catalog traversals via hfs_dir_open_meta and record-offset lookups.
    int budget = 256;
    walk_dir(fs, fs->root_inum, 0, &budget);

    const TSK_INUM_T special[] = {1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 18};
    for (size_t i = 0; i < sizeof(special) / sizeof(special[0]); ++i)
      probe_inum(fs, special[i]);
    probe_inum(fs, fs->last_inum);
    if (fs->last_inum > 0) probe_inum(fs, fs->last_inum - 1);
    if (size >= 4) {
      uint32_t v = (uint32_t)data[size - 1] | ((uint32_t)data[size - 2] << 8) |
                   ((uint32_t)data[size - 3] << 16) |
                   ((uint32_t)data[size - 4] << 24);
      probe_inum(fs, (TSK_INUM_T)v);
      probe_inum(fs, (TSK_INUM_T)(v & 0xffff));
    }

    // Path lookups -> hfs_dir_open_meta -> hfs_cat_traverse.
    const char *paths[] = {"/", "/.journal", "/$ExtentsFile", "/a/b/c",
                           "/\xe2\x80\x8b/x"};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
      TSK_INUM_T r = 0;
      (void)tsk_fs_path2inum(fs, paths[i], &r, nullptr);
      tsk_error_reset();
    }
    if (size >= 16) {
      char p[20];
      p[0] = '/';
      size_t k = 1;
      for (size_t i = size - 16; i < size - 4 && k < sizeof(p) - 1; ++i) {
        unsigned char c = data[i];
        if (c == 0) break;
        p[k++] = (c == '/') ? '/' : (char)c;
      }
      p[k] = '\0';
      TSK_INUM_T r = 0;
      (void)tsk_fs_path2inum(fs, p, &r, nullptr);
      tsk_error_reset();
    }

    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    tsk_error_reset();
    fs->close(fs);
  }
  tsk_error_reset();

  // Auto-detect path (includes HFS among all openers).
  TSK_FS_INFO *fsd = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fsd != nullptr) {
    probe_inum(fsd, fsd->root_inum);
    fsd->close(fsd);
  }
  tsk_error_reset();

  img->close(img);
  return 0;
}