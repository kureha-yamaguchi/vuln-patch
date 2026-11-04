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

static TSK_WALK_RET_ENUM count_cb(TSK_FS_FILE *f, const char *path, void *ptr) {
  size_t *cnt = (size_t *)ptr;
  (*cnt)++;
  if (*cnt > 2000) return TSK_WALK_STOP;
  return TSK_WALK_CONT;
}

// Generic probing of an opened file system: directories, file metadata,
// attributes and content reads.
static void probe_fs(TSK_FS_INFO *fs, const uint8_t *data, size_t size) {
  if (fs == nullptr) return;

  char buf[128];
  if (fs->block_size > 0 && fs->block_count > 0)
    tsk_fs_read(fs, 0, buf, sizeof(buf));

  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
  if (dir != nullptr) {
    size_t n = tsk_fs_dir_getsize(dir);
    for (size_t i = 0; i < n && i < 64; i++) {
      TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
      if (f == nullptr) continue;
      if (f->meta != nullptr) {
        int na = tsk_fs_file_attr_getsize(f);
        for (int a = 0; a < na && a < 8; a++) {
          const TSK_FS_ATTR *attr = tsk_fs_file_attr_get_idx(f, a);
          if (attr && (attr->flags & TSK_FS_ATTR_NONRES) == 0 &&
              attr->size > 0) {
            tsk_fs_attr_read(attr, 0, buf, sizeof(buf),
                             TSK_FS_FILE_READ_FLAG_NONE);
          }
        }
        tsk_fs_file_read(f, 0, buf, sizeof(buf), TSK_FS_FILE_READ_FLAG_NONE);
      }
      tsk_fs_file_close(f);
    }
    tsk_fs_dir_close(dir);
  }

  // Path lookups (for HFS these go through the catalog B-tree search).
  TSK_INUM_T inum = 0;
  tsk_fs_path2inum(fs, "/", &inum, nullptr);
  tsk_fs_path2inum(fs, "/a/b", &inum, nullptr);
  if (size >= 4) {
    char path[24];
    size_t take = size < 16 ? size : 16;
    path[0] = '/';
    size_t j = 1;
    for (size_t k = 0; k < take; k++) {
      unsigned char c = data[size - take + k];
      if (c < 0x20 || c > 0x7e) c = 'a' + (c % 26);
      path[j++] = (char)c;
    }
    path[j] = 0;
    tsk_fs_path2inum(fs, path, &inum, nullptr);
  }

  // Open a range of metadata addresses, incl. HFS special files 1..8.
  TSK_INUM_T lim = fs->last_inum;
  for (TSK_INUM_T a = fs->first_inum; a <= lim && a < fs->first_inum + 24;
       a++) {
    TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, a);
    if (f) {
      tsk_fs_file_read(f, 0, buf, sizeof(buf), TSK_FS_FILE_READ_FLAG_NONE);
      tsk_fs_file_close(f);
    }
  }

  size_t cnt = 0;
  tsk_fs_dir_walk(fs, fs->root_inum,
                  (TSK_FS_DIR_WALK_FLAG_ENUM)(TSK_FS_DIR_WALK_FLAG_ALLOC |
                                              TSK_FS_DIR_WALK_FLAG_UNALLOC),
                  count_cb, &cnt);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr) return 0;

  // ---- Explore before anchoring: sibling file system openers ----
  static const TSK_FS_TYPE_ENUM others[] = {
      TSK_FS_TYPE_NTFS_DETECT, TSK_FS_TYPE_FAT_DETECT,
      TSK_FS_TYPE_EXT_DETECT,  TSK_FS_TYPE_FFS_DETECT,
      TSK_FS_TYPE_ISO9660_DETECT, TSK_FS_TYPE_YAFFS2_DETECT,
      TSK_FS_TYPE_RAW,         TSK_FS_TYPE_SWAP,
  };
  for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
    if (TSK_FS_TYPE_ISHFS(others[i])) continue;
    TSK_FS_INFO *ofs = tsk_fs_open_img(img, 0, others[i]);
    if (ofs) {
      char b[64];
      if (ofs->block_count > 0) tsk_fs_read(ofs, 0, b, sizeof(b));
      if (!TSK_FS_TYPE_ISRAW(others[i]) && !TSK_FS_TYPE_ISSWAP(others[i]))
        probe_fs(ofs, data, size);
      ofs->close(ofs);
    }
    tsk_error_reset();
  }

  // Volume-system route: partitions opened with non-HFS types.
  TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
  if (vs) {
    for (TSK_PNUM_T p = 0; p < vs->part_count && p < 8; p++) {
      const TSK_VS_PART_INFO *part = tsk_vs_part_get(vs, p);
      if (!part) continue;
      TSK_FS_INFO *pfs = tsk_fs_open_vol(part, TSK_FS_TYPE_FAT_DETECT);
      if (pfs) pfs->close(pfs);
      tsk_error_reset();
    }
    tsk_vs_close(vs);
  }
  tsk_error_reset();

  // ---- Anchor: same mapping as the reference harness ----
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
  if (fs != nullptr) {
    TSK_INUM_T last1 = fs->last_inum;
    TSK_DADDR_T bc1 = fs->block_count;
    TSK_INUM_T root1 = fs->root_inum;

    probe_fs(fs, data, size);

    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    // Determinism oracle: re-opening the same image must yield the same
    // computed geometry (last_inum comes from the catalog traversal).
    TSK_FS_INFO *fs2 = tsk_fs_open_img(img, 0, FSTYPE);
    if (fs2 != nullptr) {
      if (fs2->last_inum != last1 || fs2->block_count != bc1 ||
          fs2->root_inum != root1) {
        fprintf(stderr,
                "[oracle:hfs-reopen-mismatch] last_inum %llu vs %llu, "
                "blocks %llu vs %llu\n",
                (unsigned long long)last1,
                (unsigned long long)fs2->last_inum,
                (unsigned long long)bc1,
                (unsigned long long)fs2->block_count);
        std::abort();
      }
      // Directory listing must be deterministic too.
      TSK_FS_DIR *d1 = tsk_fs_dir_open_meta(fs, fs->root_inum);
      TSK_FS_DIR *d2 = tsk_fs_dir_open_meta(fs2, fs2->root_inum);
      if (d1 && d2) {
        size_t n1 = tsk_fs_dir_getsize(d1), n2 = tsk_fs_dir_getsize(d2);
        if (n1 != n2) {
          fprintf(stderr,
                  "[oracle:hfs-dir-nondeterministic] %zu vs %zu entries\n",
                  n1, n2);
          std::abort();
        }
      }
      if (d1) tsk_fs_dir_close(d1);
      if (d2) tsk_fs_dir_close(d2);
      fs2->close(fs2);
    }
    fs->close(fs);
  }
  tsk_error_reset();

  // Autodetect path through all openers including HFS.
  TSK_FS_INFO *dfs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (dfs) {
    probe_fs(dfs, data, size);
    dfs->close(dfs);
  }
  tsk_error_reset();

  img->close(img);
  return 0;
}