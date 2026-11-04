#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: drive the recorded PoC bytes straight into hfs_open via the
// HFS-specific detect type, so the fuzzer starts inside the HFS dialect
// and mutates the catalog_header fields (nodesize, rootNode, totalNodes)
// that hfs_cat_traverse later trusts. The byte->API mapping for the main
// input is kept identical to the reference harness: mem_open(data,size)
// then tsk_fs_open_img(img, 0, <hfs detect>). We additionally exercise
// hfs_dir_open_meta via tsk_fs_dir_open_meta, a route no accepted harness
// drives, so on the fixed build the fuzzer can explore the leaf-node
// walk through the directory-enumeration callback.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = nullptr;

  // Same construction as the reference harness: raw bytes become the image.
  // No prefix consumed, no re-encoding, no length word.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  TSK_FS_INFO *fs = nullptr;

  // ANCHOR: route directly into hfs_open (H4). Using the HFS detect type
  // forces tsk_fs_open_img_decrypt down the HFS branch, which parses
  // hfs->catalog_header from the on-disk bytes and then hfs_find_highest_inum
  // -> hfs_cat_traverse walks the catalog B-tree. This is the PoC's own
  // crash path, reached through the HFS-specific entry rather than generic
  // auto-detect.
  try {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  } catch (...) {
    try { img->close(img); } catch (...) {}
    return 0;
  }

  if (fs != nullptr) {
    // EXPLORE: drive the parsed HFS state through the directory
    // enumeration path (hfs_dir_open_meta via tsk_fs_dir_open_meta),
    // which walks the same node/offset arrays through a different
    // callback than find_highest_inum. On the fixed build, where the
    // open no longer crashes, this opens a fresh route into the
    // leaf-node record walk that no accepted harness exercises.
    try {
      // Walk the root directory and a few metadata inums so the leaf-node
      // branch of hfs_cat_traverse gets driven with fuzzer-controlled
      // catalog bytes.
      TSK_INUM_T inums[4];
      inums[0] = fs->root_inum;
      inums[1] = fs->first_inum;
      inums[2] = fs->last_inum;
      inums[3] = fs->root_inum + 1;

      for (int i = 0; i < 4; ++i) {
        TSK_FS_DIR *dir = nullptr;
        try {
          dir = tsk_fs_dir_open_meta(fs, inums[i]);
        } catch (...) {
          dir = nullptr;
        }
        if (dir != nullptr) {
          size_t n = 0;
          try {
            n = tsk_fs_dir_getsize(dir);
          } catch (...) {
            n = 0;
          }
          // Touch a bounded number of entries to drive record-offset walks.
          size_t limit = n < 64 ? n : 64;
          for (size_t j = 0; j < limit; ++j) {
            TSK_FS_FILE *ent = nullptr;
            try {
              ent = tsk_fs_dir_get(dir, j);
            } catch (...) {
              ent = nullptr;
            }
            if (ent != nullptr) {
              // Pull the metadata record for this entry, another
              // hfs_cat_get_record_offset -> hfs_cat_traverse path.
              if (ent->name != nullptr) {
                TSK_INUM_T a = ent->name->meta_addr;
                TSK_FS_FILE *mf = nullptr;
                try {
                  mf = tsk_fs_file_open_meta(fs, nullptr, a);
                } catch (...) {
                  mf = nullptr;
                }
                if (mf != nullptr) {
                  try { tsk_fs_file_close(mf); } catch (...) {}
                }
              }
              try { tsk_fs_file_close(ent); } catch (...) {}
            }
          }
          try { tsk_fs_dir_close(dir); } catch (...) {}
        }
      }
    } catch (...) {
      // fall through to cleanup
    }

    try { fs->close(fs); } catch (...) {}
  }

  try { img->close(img); } catch (...) {}
  return 0;
}