#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4 route: drive the recorded PoC bytes through tsk_fs_open_img in
// TSK_FS_TYPE_HFS_DETECT mode (the autodetect dispatch that funnels into
// hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse exactly like the
// reference harness), but then EXPLORE a genuinely different route into the
// same region using public entry points no accepted harness calls:
//   tsk_fs_path2inum  -> ifind -> hfs_dir_open_meta -> hfs_cat_traverse
//   tsk_fs_dir_open_meta on fuzz-chosen inums -> hfs_dir_open_meta
//   tsk_fs_file_open_meta on fuzz-chosen inums
// On the vulnerable build the open itself overruns in hfs_cat_traverse and
// reproduces immediately (keeping the PoC valid as a seed); on the fixed
// build the open succeeds and these distinct calls walk the catalog B-tree
// through hfs_cat_get_record_offset / hfs_dir_open_meta.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Keep the reference harness's byte-to-API mapping EXACTLY: feed the
  // unmodified (data,size) image at offset 0. Use the HFS detect type so the
  // autodetect dispatcher routes straight into hfs_open for an HFS/HFS+ magic.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs == nullptr) {
    // Fall back to generic detect so other dialects (HFS-wrapped) still try.
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  }

  if (fs != nullptr) {
    // ---- NEW ROUTE 1: path2inum (ifind_lib) -> hfs_dir_open_meta ----
    // Build a NUL-terminated path from the tail of the fuzz input so the
    // lookup walks the catalog B-tree via hfs_cat_traverse along the
    // directory-lookup path (distinct from fls's recursive walk).
    {
      size_t plen = size;
      if (plen > 256) plen = 256;
      char *path = (char *) malloc(plen + 2);
      if (path != nullptr) {
        path[0] = '/';
        if (plen > 0) memcpy(path + 1, data, plen);
        path[plen + 1] = '\0';
        // sanitize interior NULs so the whole string is used
        for (size_t i = 1; i <= plen; ++i)
          if (path[i] == '\0') path[i] = 'a';
        TSK_INUM_T result = 0;
        tsk_fs_path2inum(fs, path, &result, nullptr);
        free(path);
      }
    }

    // ---- NEW ROUTE 2: directly open dir/meta for fuzz-chosen inums ----
    // Carve candidate inums from the fuzz bytes and give libFuzzer the whole
    // range (no clamping) so it can steer catalog nodes that drive the
    // record-offset arithmetic in hfs_cat_get_record_offset / hfs_cat_traverse.
    TSK_INUM_T inums[4];
    inums[0] = fs->root_inum;
    for (int k = 0; k < 3; ++k) {
      TSK_INUM_T v = 0;
      size_t off = (size_t)k * 4;
      for (int b = 0; b < 4; ++b) {
        uint8_t byte = (off + b < size) ? data[off + b] : 0;
        v = (v << 8) | byte;
      }
      inums[k + 1] = v;
    }

    for (int k = 0; k < 4; ++k) {
      // hfs_dir_open_meta via tsk_fs_dir_open_meta (catalog traversal path)
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inums[k]);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        if (n > 64) n = 64;
        for (size_t i = 0; i < n; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr) {
            int na = tsk_fs_file_attr_getsize(f);
            for (int ai = 0; ai < na && ai < 8; ++ai)
              (void) tsk_fs_file_attr_get_idx(f, ai);
            tsk_fs_file_close(f);
          }
        }
        tsk_fs_dir_close(dir);
      }

      // hfs metadata open via tsk_fs_file_open_meta (another consumer)
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, inums[k]);
      if (mf != nullptr)
        tsk_fs_file_close(mf);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}