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

// Root-cause probe for hfs_cat_traverse: catalog B-tree node contents
// (record offsets / key lengths) are trusted against nodesize. We reach the
// traversal through several distinct public entry points: volume-system
// partitions, root dir open (hfs_dir_open_meta), per-inode lookups
// (hfs_cat_get_record_offset), path lookup, dir/meta walks.

static int g_walk_budget = 0;

static TSK_WALK_RET_ENUM dir_walk_cb(TSK_FS_FILE *f, const char *path,
                                     void *ptr) {
  (void)path;
  (void)ptr;
  if (f && f->meta) {
    char buf[64];
    tsk_fs_file_read(f, 0, buf, sizeof(buf), TSK_FS_FILE_READ_FLAG_NONE);
  }
  if (--g_walk_budget <= 0) return TSK_WALK_STOP;
  return TSK_WALK_CONT;
}

static TSK_WALK_RET_ENUM meta_walk_cb(TSK_FS_FILE *f, void *ptr) {
  (void)f;
  (void)ptr;
  if (--g_walk_budget <= 0) return TSK_WALK_STOP;
  return TSK_WALK_CONT;
}

static void probe_file(TSK_FS_FILE *file) {
  if (!file) return;
  int n = tsk_fs_file_attr_getsize(file);
  for (int i = 0; i < n && i < 8; ++i) {
    const TSK_FS_ATTR *a = tsk_fs_file_attr_get_idx(file, i);
    if (!a) continue;
    char buf[128];
    tsk_fs_attr_read(a, 0, buf, sizeof(buf), TSK_FS_FILE_READ_FLAG_NONE);
  }
}

static void drive_fs(TSK_FS_INFO *fs) {
  // Root directory: hfs_dir_open_meta -> hfs_cat_traverse
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
  if (dir) {
    size_t n = tsk_fs_dir_getsize(dir);
    for (size_t i = 0; i < n && i < 32; ++i) {
      TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
      if (!f) continue;
      if (f->name && f->name->name && f->name->name[0]) {
        char path[600];
        snprintf(path, sizeof(path), "/%s", f->name->name);
        TSK_INUM_T inum = 0;
        tsk_fs_path2inum(fs, path, &inum, NULL);
      }
      probe_file(f);
      if (f->meta && f->meta->type == TSK_FS_META_TYPE_DIR &&
          f->meta->addr != fs->root_inum) {
        TSK_FS_DIR *sub = tsk_fs_dir_open_meta(fs, f->meta->addr);
        if (sub) tsk_fs_dir_close(sub);
      }
      tsk_fs_file_close(f);
    }
    tsk_fs_dir_close(dir);
  }

  // Per-inode lookups: hfs_inode_lookup -> hfs_cat_get_record_offset -> traverse
  TSK_INUM_T lim = fs->last_inum;
  if (lim > fs->first_inum + 48) lim = fs->first_inum + 48;
  for (TSK_INUM_T i = fs->first_inum; i <= lim; ++i) {
    TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, NULL, i);
    if (f) {
      probe_file(f);
      tsk_fs_file_close(f);
    }
  }

  TSK_INUM_T r = 0;
  tsk_fs_path2inum(fs, "/", &r, NULL);
  tsk_fs_path2inum(fs, "/.journal", &r, NULL);
  tsk_fs_path2inum(fs, "/a/b/c", &r, NULL);

  g_walk_budget = 64;
  tsk_fs_dir_walk(fs, fs->root_inum, TSK_FS_DIR_WALK_FLAG_RECURSE, dir_walk_cb,
                  NULL);

  g_walk_budget = 64;
  TSK_INUM_T end = fs->last_inum;
  if (end > fs->first_inum + 64) end = fs->first_inum + 64;
  tsk_fs_meta_walk(fs, fs->first_inum, end, TSK_FS_META_FLAG_ALLOC,
                   meta_walk_cb, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr) return 0;

  const TSK_FS_TYPE_ENUM anchor = (TSK_FS_TYPE_ENUM)(FSTYPE);

  // ---- Explore before anchoring: other parsers on the same bytes ----
  {
    const TSK_FS_TYPE_ENUM others[] = {
        TSK_FS_TYPE_NTFS, TSK_FS_TYPE_FAT_DETECT, TSK_FS_TYPE_EXT_DETECT,
        TSK_FS_TYPE_FFS_DETECT, TSK_FS_TYPE_ISO9660, TSK_FS_TYPE_YAFFS2};
    for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); ++i) {
      if (others[i] == anchor) continue;
      TSK_FS_INFO *o = tsk_fs_open_img(img, 0, others[i]);
      if (o) o->close(o);
      tsk_error_reset();
    }
  }

  // Volume-system route: tsk_fs_open_vol -> tsk_fs_open_vol_decrypt ->
  // hfs_open at a partition offset (different offset path into traversal).
  {
    TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
    if (vs) {
      for (TSK_PNUM_T p = 0; p < vs->part_count && p < 8; ++p) {
        const TSK_VS_PART_INFO *part = tsk_vs_part_get(vs, p);
        if (!part || !(part->flags & TSK_VS_PART_FLAG_ALLOC)) continue;
        TSK_FS_INFO *pfs = tsk_fs_open_vol(part, anchor);
        if (pfs) {
          drive_fs(pfs);
          pfs->close(pfs);
        }
        tsk_error_reset();
      }
      tsk_vs_close(vs);
    }
    tsk_error_reset();
  }

  // ---- Anchor: same mapping as the reference harness ----
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, anchor);
  if (fs != nullptr) {
    TSK_INUM_T last1 = fs->last_inum, root1 = fs->root_inum,
               first1 = fs->first_inum;
    TSK_DADDR_T blocks1 = fs->block_count;
    unsigned int bsize1 = fs->block_size;

    drive_fs(fs);

    // Determinism oracle: reopening identical bytes must yield the same
    // geometry (hfs_find_highest_inum result in particular).
    TSK_FS_INFO *fs2 = tsk_fs_open_img(img, 0, anchor);
    if (fs2 != nullptr) {
      if (fs2->last_inum != last1 || fs2->root_inum != root1 ||
          fs2->first_inum != first1 || fs2->block_count != blocks1 ||
          fs2->block_size != bsize1) {
        fprintf(stderr,
                "[oracle:reopen-nondeterministic] last %llu vs %llu, root "
                "%llu vs %llu, blocks %llu vs %llu\n",
                (unsigned long long)last1,
                (unsigned long long)fs2->last_inum,
                (unsigned long long)root1,
                (unsigned long long)fs2->root_inum,
                (unsigned long long)blocks1,
                (unsigned long long)fs2->block_count);
        std::abort();
      }
      fs2->close(fs2);
    }

    fs->close(fs);
  }
  tsk_error_reset();

  img->close(img);
  return 0;
}