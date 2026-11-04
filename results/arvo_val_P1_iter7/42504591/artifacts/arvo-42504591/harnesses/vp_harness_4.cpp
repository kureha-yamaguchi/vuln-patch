#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// Write a buffer to a temp file and run both readHeader() and read() on it.
static void run_ply(const uint8_t *buf, size_t len, const char *tag) {
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d.%s", getpid(), tag);

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return;
  if (len)
    fwrite(buf, len, 1, fp);
  fclose(fp);

  // Route 1: readHeader() alone (distinct public entry point in the region).
  {
    pcl::PCLPointCloud2 cloud_h;
    pcl::PLYReader reader_h;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0, data_type = 0;
    unsigned int data_idx = 0;
    int offset = 0;
    reader_h.readHeader(filename, cloud_h, origin, orientation,
                        ply_version, data_type, data_idx, offset);
  }

  // Route 2: full read() (anchors the PoC path; drives body parsing into
  // vertexScalarPropertyCallback<...>).
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }

  unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --- Anchor: feed the raw fuzz bytes exactly as the reference harness does,
  //     so the recorded PoC still reproduces its path.
  run_ply(data, size, "raw");

  // --- Explore H3: synthesize a PLY whose vertex property is declared as
  //     float64, so scalarPropertyDefinitionCallback<double> binds
  //     vertexScalarPropertyCallback<double>. The fuzzer owns the declared
  //     vertex count and the number/size of body tokens, so the double-typed
  //     unchecked memcpy at a computed offset can overflow.
  if (size >= 4) {
    // Carve a declared vertex count directly from the fuzz bytes; give the
    // fuzzer the full range (no clamping to "safe" values).
    uint32_t declared =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    // Keep the header's textual count bounded enough that it allocates a
    // buffer but still lets the body over- or under-run it; the body length
    // is what violates the allocation assumption.
    uint32_t count = declared % 4096u; // header-declared vertex count

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    std::string ply;
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    ply += std::to_string(count);
    ply += "\n";
    // float64 property => double callback instantiation (H3).
    ply += "property float64 x\n";
    ply += "property float64 y\n";
    ply += "property float64 z\n";
    ply += "end_header\n";

    // Append the fuzz payload as the ascii body. parse_scalar_property reads
    // whitespace-separated tokens and invokes the callback per token with no
    // bound against the allocated buffer; let the fuzzer shape how many tokens
    // appear versus the declared count.
    ply.append(reinterpret_cast<const char *>(payload), payload_len);
    if (ply.empty() || ply.back() != '\n')
      ply += "\n";

    run_ply(reinterpret_cast<const uint8_t *>(ply.data()), ply.size(),
            "f64ascii");
  }

  // --- Explore H3 (binary variant): same float64 properties but a binary
  //     body, driving the binary branch of parse_scalar_property<double>.
  if (size >= 8) {
    uint32_t declared =
        (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
        ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    uint32_t count = declared % 4096u;

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    std::string ply;
    ply += "ply\n";
    ply += "format binary_little_endian 1.0\n";
    ply += "element vertex ";
    ply += std::to_string(count);
    ply += "\n";
    ply += "property float64 x\n";
    ply += "property float64 y\n";
    ply += "property float64 z\n";
    ply += "end_header\n";

    size_t hdr = ply.size();
    std::string buf;
    buf.reserve(hdr + payload_len);
    buf.append(ply);
    buf.append(reinterpret_cast<const char *>(payload), payload_len);

    run_ply(reinterpret_cast<const uint8_t *>(buf.data()), buf.size(),
            "f64bin");
  }

  return 0;
}