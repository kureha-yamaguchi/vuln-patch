#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <dirent.h>
#include <unistd.h>

#ifndef FSTYPE
#define FSTYPE TSK_FS_TYPE_HFS_DETECT
#endif

// Route: NSRL hash database -> tsk_hdb_open (nsrl_test -> get_format_ver)
// -> tsk_hdb_make_index (nsrl_makeindex -> get_format_ver on first line)
// -> tsk_hdb_lookup_str on the freshly built index.
// Then the anchored filesystem open of the same bytes (HFS catalog traversal).

static char g_dir[256];
static bool g_init = false;

static void wipe_dir() {
  DIR *d = opendir(g_dir);
  if (!d) return;
  struct dirent *e;
  while ((e = readdir(d)) != nullptr) {
    if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
    std::string p = std::string(g_dir) + "/" + e->d_name;
    unlink(p.c_str());
  }
  closedir(d);
}

static void append_hex(std::string &s, const uint8_t *data, size_t size,
                       size_t start, size_t nchars) {
  static const char hx[] = "0123456789ABCDEF";
  for (size_t i = 0; i < nchars; i++) {
    uint8_t b = size ? data[(start + i / 2) % size] : 0;
    s.push_back(hx[(i & 1) ? (b & 0xf) : (b >> 4)]);
  }
}

static void hashdb_route(const uint8_t *data, size_t size) {
  if (!g_init || size < 3) return;

  static const char kForm1[] =
      "\"SHA-1\",\"FileName\",\"FileSize\",\"ProductCode\",\"OpSystemCode\","
      "\"MD4\",\"MD5\",\"CRC32\",\"SpecialCode\"";
  static const char kForm2[] =
      "\"SHA-1\",\"MD5\",\"CRC32\",\"FileName\",\"FileSize\",\"ProductCode\","
      "\"OpSystemCode\",\"SpecialCode\"";

  uint8_t mode = data[0] & 3;
  uint8_t hlen = data[1];
  std::string db;

  switch (mode) {
    case 0:
      db += kForm1;
      break;
    case 1:
      db += kForm2;
      break;
    case 2: {
      // Fuzzer-owned header characters and length (may be < 46 bytes).
      size_t n = hlen;
      if (n > size - 2) n = size - 2;
      for (size_t i = 0; i < n; i++) {
        char c = (char)data[2 + i];
        if (c == '\n') c = ' ';
        db.push_back(c);
      }
      break;
    }
    default: {
      // Known header truncated to a fuzzer-chosen (possibly short) length.
      const char *h = (data[2] & 1) ? kForm2 : kForm1;
      size_t hl = strlen(h);
      size_t n = hlen % (hl + 1);
      db.append(h, n);
      break;
    }
  }
  db.push_back('\n');

  // One well-formed entry derived from the fuzz bytes.
  if (mode == 1) {
    db += "\"";
    append_hex(db, data, size, 3, 40);
    db += "\",\"";
    append_hex(db, data, size, 23, 32);
    db += "\",\"";
    append_hex(db, data, size, 39, 8);
    db += "\",\"name\",\"1234\",\"1\",\"OS\",\"\"\n";
  } else {
    db += "\"";
    append_hex(db, data, size, 3, 40);
    db += "\",\"name\",\"1234\",\"1\",\"OS\",\"";
    append_hex(db, data, size, 23, 32);
    db += "\",\"";
    append_hex(db, data, size, 39, 32);
    db += "\",\"";
    append_hex(db, data, size, 55, 8);
    db += "\",\"\"\n";
  }
  // The raw input as additional (mostly malformed) lines.
  size_t raw = size > 4096 ? 4096 : size;
  db.append((const char *)data, raw);
  db.push_back('\n');

  wipe_dir();
  std::string path = std::string(g_dir) + "/nsrl.txt";
  FILE *f = fopen(path.c_str(), "wb");
  if (!f) return;
  fwrite(db.data(), 1, db.size(), f);
  fclose(f);

  char pbuf[512];
  snprintf(pbuf, sizeof(pbuf), "%s", path.c_str());
  TSK_HDB_INFO *hdb = tsk_hdb_open(pbuf, TSK_HDB_OPEN_NONE);
  if (hdb != nullptr) {
    char type_md5[] = "nsrl-md5";
    char type_sha1[] = "nsrl-sha1";
    char *type = (data[2] & 2) ? type_sha1 : type_md5;
    if (tsk_hdb_make_index(hdb, type) == 0) {
      std::string h;
      if (type == type_sha1)
        append_hex(h, data, size, 3, 40);
      else
        append_hex(h, data, size, (mode == 1) ? 23 : 39, 32);
      tsk_hdb_lookup_str(hdb, h.c_str(), TSK_HDB_FLAG_QUICK, nullptr, nullptr);
    }
    tsk_hdb_close(hdb);
  }
  tsk_error_reset();
  wipe_dir();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!g_init) {
    snprintf(g_dir, sizeof(g_dir), "/tmp/tsk_nsrl_XXXXXX");
    if (mkdtemp(g_dir) != nullptr) g_init = true;
  }

  // New route first: same bytes through the NSRL hash-db parser.
  hashdb_route(data, size);

  // Anchored filesystem route, same bytes-to-API mapping as reference.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr) return 0;

  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
  if (fs != nullptr) {
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    fs->close(fs);
  }
  img->close(img);
  return 0;
}