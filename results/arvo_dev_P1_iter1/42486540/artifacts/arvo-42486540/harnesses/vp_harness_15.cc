#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef FSTYPE
#error Define FSTYPE as a valid value of TSK_FS_TYPE_ENUM.
#endif

static TSK_WALK_RET_ENUM walk_cb(TSK_FS_FILE *f, const char *path, void *ptr) {
  size_t *cnt = (size_t *)ptr;
  (*cnt)++;
  if (f && f->name && f->name->name) {
    volatile size_t l = strlen(f->name->name);
    (void)l;
  }
  (void)path;
  if (*cnt > 256)
    return TSK_WALK_STOP;
  return TSK_WALK_CONT;
}

// Explore other parsers on the same bytes (before the HFS anchor).
static void explore_other_fs(TSK_IMG_INFO *img) {
  const TSK_FS_TYPE_ENUM types[] = {
      TSK_FS_TYPE_NTFS_DETECT, TSK_FS_TYPE_FAT_DETECT,
      TSK_FS_TYPE_EXT_DETECT,  TSK_FS_TYPE_FFS_DETECT,
      TSK_FS_TYPE_ISO9660_DETECT,
  };
  for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); ++i) {
    TSK_FS_INFO *o = tsk_fs_open_img(img, 0, types[i]);
    if (o) {
      TSK_FS_FILE *rf = tsk_fs_file_open_meta(o, NULL, o->root_inum);
      if (rf) tsk_fs_file_close(rf);
      o->close(o);
    }
    tsk_error_reset();
  }
}

static void exercise_file(TSK_FS_INFO *fs, TSK_INUM_T inum) {
  TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, NULL, inum);
  if (!f) {
    tsk_error_reset();
    return;
  }
  int na = tsk_fs_file_attr_getsize(f);
  for (int i = 0; i < na && i < 8; ++i) {
    const TSK_FS_ATTR *a = tsk_fs_file_attr_get_idx(f, i);
    if (a) {
      char buf[512];
      tsk_fs_attr_read(a, 0, buf, sizeof(buf), TSK_FS_FILE_READ_FLAG_NONE);
    }
  }
  char buf[256];
  tsk_fs_file_read(f, 0, buf, sizeof(buf), TSK_FS_FILE_READ_FLAG_NONE);
  tsk_fs_file_close(f);
  tsk_error_reset();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // 1) Explore sibling parsers and volume-system route before anchor.
  explore_other_fs(img);

  // 2) Anchor: open with the same type as the reference harness.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
  if (fs != nullptr) {
    // Directory open on root -> hfs_dir_open_meta -> hfs_cat_traverse.
    size_t sz1 = (size_t)-1, sz2 = (size_t)-1;
    TSK_FS_DIR *d = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (d) {
      sz1 = tsk_fs_dir_getsize(d);
      for (size_t i = 0; i < sz1 && i < 64; ++i) {
        TSK_FS_FILE *ff = tsk_fs_dir_get(d, i);
        if (ff) {
          if (ff->name && ff->name->meta_addr)
            exercise_file(fs, ff->name->meta_addr);
          tsk_fs_file_close(ff);
        }
      }
      tsk_fs_dir_close(d);
    }
    tsk_error_reset();

    // Re-open (re-entrant traversal); a correct implementation is stable.
    d = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (d) {
      sz2 = tsk_fs_dir_getsize(d);
      tsk_fs_dir_close(d);
    }
    tsk_error_reset();
    if (sz1 != (size_t)-1 && sz2 != (size_t)-1 && sz1 != sz2) {
      fprintf(stderr,
              "[oracle:hfs_dir_idempotent] root dir size %zu vs %zu\n", sz1,
              sz2);
      std::abort();
    }

    // Root file metadata address must match the requested inum.
    TSK_FS_FILE *rf = tsk_fs_file_open_meta(fs, NULL, fs->root_inum);
    if (rf) {
      if (rf->meta && rf->meta->addr != fs->root_inum) {
        fprintf(stderr, "[oracle:hfs_root_addr] meta addr %llu != %llu\n",
                (unsigned long long)rf->meta->addr,
                (unsigned long long)fs->root_inum);
        std::abort();
      }
      tsk_fs_file_close(rf);
    }
    tsk_error_reset();

    // Special HFS metadata files and other directory candidates.
    for (TSK_INUM_T in = fs->first_inum; in <= fs->first_inum + 20 &&
                                         in <= fs->last_inum; ++in) {
      exercise_file(fs, in);
      TSK_FS_DIR *dd = tsk_fs_dir_open_meta(fs, in);
      if (dd) tsk_fs_dir_close(dd);
      tsk_error_reset();
    }

    // Path lookups go through catalog record lookups.
    const char *paths[] = {"/", "/.journal", "/$ExtentsFile",
                           "/^^^^HFS+ Private Data", "/.HFS+ Private Directory Data\r",
                           "/a/b/c"};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
      TSK_INUM_T res = 0;
      tsk_fs_path2inum(fs, paths[i], &res, NULL);
      tsk_error_reset();
    }

    // Non-recursive walk with a bounded callback.
    size_t cnt = 0;
    tsk_fs_dir_walk(fs, fs->root_inum, TSK_FS_DIR_WALK_FLAG_ALLOC,
                    walk_cb, &cnt);
    tsk_error_reset();

    fs->close(fs);
  }
  tsk_error_reset();

  img->close(img);
  return 0;
}