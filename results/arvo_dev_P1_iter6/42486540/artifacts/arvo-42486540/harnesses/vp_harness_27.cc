#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the recorded PoC bytes through the exact same byte-to-API mapping
// as the reference harness (mem_open -> tsk_fs_open_img at offset 0 with
// TSK_FS_TYPE_DETECT), which reaches hfs_open -> hfs_find_highest_inum ->
// hfs_cat_traverse. After the anchor open, explore NEW routes into the region
// that the accepted harnesses do not exercise: tsk_fs_path2inum (ifind_lib),
// tsk_fs_file_attr_getsize / tsk_fs_file_attr_get_idx, so that on the fixed
// build (where the known crash is gone) the fuzzer explores these paths.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // EXACT reference mapping: whole buffer becomes the in-memory image.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: identical call to the reference harness. This is the PoC's own
  // route; it enters hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // --- NEW ROUTE 1: tsk_fs_path2inum (ifind_lib) ---
    // Drives the same opened/trusted catalog through a path-based lookup,
    // which re-enters the catalog B-tree walk (hfs_cat_get_record_offset ->
    // hfs_cat_traverse) along a key-search traversal the fls target never
    // exercises. Use a path carved from the fuzz bytes.
    {
      TSK_INUM_T result = 0;
      char pathbuf[64];
      size_t n = 0;
      if (size > 1) {
        // carve a path string from the tail of the input
        size_t off = size / 2;
        for (size_t i = off; i < size && n < sizeof(pathbuf) - 1; ++i) {
          char c = (char) data[i];
          if (c == '\0') c = '/';
          pathbuf[n++] = c;
        }
      }
      if (n == 0) {
        pathbuf[n++] = '/';
      }
      pathbuf[n] = '\0';
      (void) tsk_fs_path2inum(fs, pathbuf, &result, nullptr);
    }

    // --- NEW ROUTE 2: metadata open + attribute enumeration ---
    // tsk_fs_file_open_meta on the fuzzer-reachable root inum, then
    // walk its attributes via tsk_fs_file_attr_getsize /
    // tsk_fs_file_attr_get_idx (fs_file.c paths not hit by fls recursion
    // on this entry). Attribute access can re-read the catalog attr.
    {
      TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
      if (file != nullptr) {
        int ac = tsk_fs_file_attr_getsize(file);
        for (int i = 0; i < ac; ++i) {
          (void) tsk_fs_file_attr_get_idx(file, i);
        }
        tsk_fs_file_close(file);
      }
    }

    // --- NEW ROUTE 3: directory enumeration via tsk_fs_dir_open_meta ---
    // hfs_dir_open_meta is another caller of hfs_cat_traverse (H2 neighbour);
    // reach it on the root inum carved differently from fls's recursion.
    {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
      if (dir != nullptr) {
        size_t cnt = tsk_fs_dir_getsize(dir);
        for (size_t i = 0; i < cnt; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr) {
            tsk_fs_file_close(f);
          }
        }
        tsk_fs_dir_close(dir);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}