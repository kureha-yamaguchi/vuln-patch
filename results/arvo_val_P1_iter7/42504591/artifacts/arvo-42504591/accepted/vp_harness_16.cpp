#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H1: drive pcl::io::ply::ply_parser::parse_scalar_property<float> through
// the binary_little_endian branch, reaching vertexScalarPropertyCallback<float>
// along a different format path than the ASCII PoC.
//
// Route 1 (anchor): feed the raw PoC bytes to PLYReader::read exactly like the
//   reference harness (same file-based byte-to-API mapping, no re-encoding), so
//   the seeded PoC still reproduces the known crash.
// Route 2 (new): synthesise a binary_little_endian PLY whose header-declared
//   vertex count and property list are carved from the fuzz bytes, with a raw
//   little-endian float payload spliced in. The fuzzer owns N and the payload
//   length, so declared count vs. values-in-stream can diverge and overflow the
//   buffer via the binary read path.

static int write_and_read(const uint8_t *buf, size_t n) {
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  if (n)
    fwrite(buf, 1, n, fp);
  fclose(fp);

  pcl::PCLPointCloud2 cloud_blob;
  pcl::PLYReader reader;
  reader.read(filename, cloud_blob);

  unlink(filename);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // --- Route 2: binary_little_endian variant built in-harness ---
  // Carve the declared vertex count and property count from the fuzz bytes.
  // Give the fuzzer the full range for the count; do not clamp to "safe".
  {
    uint32_t vcount = 0;
    unsigned nprops = 1;
    size_t p = 0;
    if (size >= 4) {
      vcount = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
               ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
      p = 4;
    } else {
      vcount = data[0];
      p = 1;
    }
    if (p < size)
      nprops = (unsigned)(data[p] % 6) + 1; // 1..6 scalar float properties
    if (p < size)
      p++;

    // Keep the declared count bounded enough that the buffer is actually
    // allocated (huge counts just make allocation fail). Cap the declared
    // allocation footprint but still let it mismatch the payload size.
    uint32_t declared = vcount % 4096u;

    static const char *names[6] = {"x", "y", "z", "nx", "ny", "nz"};

    std::string hdr;
    hdr += "ply\n";
    hdr += "format binary_little_endian 1.0\n";
    hdr += "element vertex ";
    {
      char numbuf[32];
      snprintf(numbuf, sizeof(numbuf), "%u", declared);
      hdr += numbuf;
    }
    hdr += "\n";
    for (unsigned i = 0; i < nprops; ++i) {
      hdr += "property float ";
      hdr += names[i];
      hdr += "\n";
    }
    hdr += "end_header\n";

    // The remaining fuzz bytes are the raw little-endian binary payload. Its
    // length is fuzzer-controlled and not re-validated against the allocation,
    // so parse_scalar_property keeps invoking the callback past the buffer.
    std::string full = hdr;
    if (p < size)
      full.append(reinterpret_cast<const char *>(data + p), size - p);

    write_and_read(reinterpret_cast<const uint8_t *>(full.data()),
                   full.size());
  }

  // --- Route 1 (anchor): the exact reference mapping so the seeded PoC
  //     reproduces the original crash through the ASCII path. ---
  write_and_read(data, size);

  return 0;
}