#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

// New route into the hfs catalog B-tree traversal region.
//
// Anchor: same bytes -> mem_open() -> tsk_fs_open_img_decrypt() with an
// explicit HFS type, which calls hfs_open() -> hfs_find_highest_inum() ->
// hfs_cat_traverse() (the recorded crash path).
//
// Divergence: instead of driving fls / dir_open_meta (covered by earlier
// harnesses), we drive the *path resolution* and *metadata open* entry
// points -- tsk_fs_path2inum() and tsk_fs_file_open_meta().  Both of these
// descend into the HFS catalog B-tree via hfs_cat_get_record_offset() ->
// hfs_cat_traverse(), exercising the same root-cause code (index/leaf node
// record-offset handling over a possibly-undersized tsk_malloc'd node
// buffer) along call paths no accepted harness has entered.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Drive the explicit-HFS open path (not the generic autodetect FSTYPE
  // used by the reference harness).  This reaches hfs_open ->
  // hfs_find_highest_inum -> hfs_cat_traverse directly.
  TSK_FS_INFO *fs =
      tsk_fs_open_img_decrypt(img, 0, TSK_FS_TYPE_HFS_DETECT, "");

  if (fs != nullptr) {
    // Route 1: path resolution.  tsk_fs_path2inum walks the catalog
    // B-tree via hfs_cat_get_record_offset -> hfs_cat_traverse, a
    // distinct entry into the touched region.  Build the lookup path
    // from the fuzz payload so mutations vary which catalog records are
    // probed.
    size_t pathlen = size - 1;
    if (pathlen > 255)
      pathlen = 255;

    char *path = (char *) malloc(pathlen + 2);
    if (path != nullptr) {
      path[0] = '/';
      for (size_t i = 0; i < pathlen; ++i) {
        unsigned char c = data[i];
        // keep it a plausible path component set; map control / slash
        // noise into printable chars so we exercise name comparison
        // rather than immediately bottoming out.
        if (c == 0 || c == '/')
          c = 'a';
        path[i + 1] = (char) c;
      }
      path[pathlen + 1] = '\0';

      TSK_INUM_T result = 0;
      int8_t r = tsk_fs_path2inum(fs, path, &result, nullptr);

      // Route 2: if the path resolved, open its metadata, which again
      // consults the catalog B-tree for the resolved inum.
      if (r == 0) {
        TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, result);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }

      free(path);
    }

    // Route 3: directly open metadata for an inum derived from the input,
    // including fs->root_inum and a fuzz-chosen value, hitting the
    // catalog traversal for arbitrary CNIDs (a different sibling of the
    // highest-inum traversal that originally crashed).
    TSK_INUM_T inums[2];
    inums[0] = fs->root_inum;
    inums[1] = (TSK_INUM_T)
        (((uint32_t) data[0]) |
         ((uint32_t) data[1] << 8) |
         ((uint32_t) data[2] << 16) |
         ((uint32_t) data[3] << 24));

    for (int i = 0; i < 2; ++i) {
      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, inums[i]);
      if (f != nullptr)
        tsk_fs_file_close(f);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}