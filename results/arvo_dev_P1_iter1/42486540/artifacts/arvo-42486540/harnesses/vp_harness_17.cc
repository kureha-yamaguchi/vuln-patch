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

static TSK_WALK_RET_ENUM walk_cb(TSK_FS_FILE *f, const char *path, void *ptr) {
  size_t *cnt = (size_t *)ptr;
  (*cnt)++;
  if (f && f->meta) {
    int n = tsk_fs_file_attr_getsize(f);
    for (int i = 0; i < n && i < 4; i++) {
      const TSK_FS_ATTR *a = tsk_fs_file_attr_get_idx(f, i);
      if (a && a->size > 0) {
        char buf[64];
        tsk_fs_attr_read(a, 0, buf, sizeof(buf), TSK_FS_FILE_READ_FLAG_NONE);
      }
    }
  }
  if (*cnt > 256)
    return TSK_WALK_STOP;
  return TSK_WALK_CONT;
}

static void try_open_close(TSK_IMG_INFO *img, TSK_FS_TYPE_ENUM t) {
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, t);
  if (fs) {
    TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (d) {
      size_t n = tsk_fs_dir_getsize(d);
      for (size_t i = 0; i < n && i < 16; i++) {
        TSK_FS_FILE *f = tsk_fs_dir_get(d, i);
        if (f) tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(d);
    }
    fs->close(fs);
  }
  tsk_error_reset();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ---- Explore before anchor: other (non-HFS) openers on the same bytes ----
  try_open_close(img, TSK_FS_TYPE_NTFS_DETECT);
  try_open_close(img, TSK_FS_TYPE_FAT_DETECT);
  try_open_close(img, TSK_FS_TYPE_EXT_DETECT);
  try_open_close(img, TSK_FS_TYPE_FFS_DETECT);
  try_open_close(img, TSK_FS_TYPE_ISO9660_DETECT);
  try_open_close(img, TSK_FS_TYPE_YAFFS2_DETECT);
  try_open_close(img, TSK_FS_TYPE_RAW);
  try_open_close(img, TSK_FS_TYPE_SWAP);

  // Volume-system route into tsk_fs_open_vol(_decrypt), non-HFS types only.
  {
    TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
    if (vs) {
      for (TSK_PNUM_T i = 0; i < vs->part_count && i < 8; i++) {
        const TSK_VS_PART_INFO *p = tsk_vs_part_get(vs, i);
        if (!p || !(p->flags & TSK_VS_PART_FLAG_ALLOC))
          continue;
        TSK_FS_INFO *pf = tsk_fs_open_vol(p, TSK_FS_TYPE_FAT_DETECT);
        if (pf) pf->close(pf);
        tsk_error_reset();
      }
      vs->close(vs);
    }
    tsk_error_reset();
  }

  // ---- Anchor: same mapping as the reference harness ----
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
  if (fs != nullptr) {
    // Drive hfs_dir_open_meta -> hfs_cat_traverse (a different caller than open).
    size_t s1 = (size_t)-1, s2 = (size_t)-1;
    TSK_FS_DIR *d1 = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (d1) {
      s1 = tsk_fs_dir_getsize(d1);
      for (size_t i = 0; i < s1 && i < 32; i++) {
        TSK_FS_FILE *f = tsk_fs_dir_get(d1, i);
        if (f) {
          if (f->name && f->name->meta_addr &&
              (f->name->type == TSK_FS_NAME_TYPE_DIR)) {
            // Sub-directory: another hfs_cat_traverse via dir open.
            TSK_FS_DIR *sd = tsk_fs_dir_open_meta(fs, f->name->meta_addr);
            if (sd) tsk_fs_dir_close(sd);
            tsk_error_reset();
          }
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(d1);
    }
    tsk_error_reset();

    TSK_FS_DIR *d2 = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (d2) {
      s2 = tsk_fs_dir_getsize(d2);
      tsk_fs_dir_close(d2);
    }
    tsk_error_reset();

    if (s1 != (size_t)-1 && s2 != (size_t)-1 && s1 != s2) {
      fprintf(stderr,
              "[oracle:hfs_dir_nondeterministic] root dir size %zu vs %zu\n",
              s1, s2);
      std::abort();
    }

    // Path lookups -> hfs_cat_get_record_offset / catalog traversal.
    const char *paths[] = {"/", "/$ExtentsFile", "/$CatalogFile",
                           "/$AllocationFile", "/$AttributesFile",
                           "/.HFS+ Private Directory Data\r", "/a/b"};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
      TSK_INUM_T inum = 0;
      tsk_fs_path2inum(fs, paths[i], &inum, nullptr);
      tsk_error_reset();
    }

    // Open metadata by CNID: catalog file lookup by key.
    TSK_INUM_T lim = fs->last_inum;
    if (lim > fs->first_inum + 40)
      lim = fs->first_inum + 40;
    for (TSK_INUM_T in = fs->first_inum; in <= lim; in++) {
      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, in);
      if (f) {
        const TSK_FS_ATTR *a =
            tsk_fs_attrlist_get(f->meta ? f->meta->attr : nullptr,
                                TSK_FS_ATTR_TYPE_DEFAULT);
        (void)a;
        tsk_fs_file_close(f);
      }
      tsk_error_reset();
    }

    // Recursive walk (sibling traversal path).
    size_t cnt = 0;
    tsk_fs_dir_walk(fs, fs->root_inum,
                    (TSK_FS_DIR_WALK_FLAG_ENUM)(TSK_FS_DIR_WALK_FLAG_RECURSE |
                                                TSK_FS_DIR_WALK_FLAG_ALLOC |
                                                TSK_FS_DIR_WALK_FLAG_UNALLOC),
                    walk_cb, &cnt);
    tsk_error_reset();

    fs->close(fs);
  }
  tsk_error_reset();

  img->close(img);
  return 0;
}