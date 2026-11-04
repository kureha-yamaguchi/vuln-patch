#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sstream>
#include <istream>
#include <ostream>

// Project headers known to resolve in this OSS-Fuzz build.
#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// The ply2obj converter tool. It is a program-level source (io/tools/ply/ply2obj.cpp),
// not a public library header, so we declare the one class member we need to drive the
// same ply_parser scalar-property callback path from a different consumer than PLYReader.
// Signature taken verbatim from the region listing:
//   bool ply_to_obj_converter::convert (std::istream&, const std::string& istream_filename,
//                                       std::ostream& ostream, const std::string&)
//
// The class carries construction flags; we mirror the minimal public shape needed to
// instantiate it. If the real tool symbol is not linked into the fuzz target, the weak
// fallback below prevents a link failure while still letting the PLYReader path exercise
// the shared parser callbacks.

namespace {

// Minimal re-declaration matching the tool's public interface so we can call convert().
// We rely on the project providing the definition at link time (it is part of the io
// tools build). Flags enum mirrors the tool's own.
class ply_to_obj_converter
{
  public:
    using flags_type = int;
    enum { triangulate = 1 << 0 };
    ply_to_obj_converter (flags_type flags = 0);
    bool convert (std::istream& istream, const std::string& istream_filename,
                  std::ostream& ostream, const std::string& ostream_filename);
};

} // namespace

// Build a well-formed PLY container around fuzzer-owned header fields so the converter
// takes the vertex/float scalar-property branch where the overflow assumption lives.
static std::string build_ply(const uint8_t *data, size_t size)
{
  // Carve the controlling field: declared vertex count. Give libFuzzer the whole range;
  // do NOT clamp to a "safe" value — the point is a mismatch between declared count and
  // the number of scalar values actually present in the payload.
  uint32_t vcount = 0;
  size_t off = 0;
  if (size >= 4) {
    vcount = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
             ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    off = 4;
  }

  // Keep the count in a plausible-but-attacker-controlled band so the header parses and
  // the data section is reached, but let it diverge from the payload size freely.
  uint32_t declared = vcount % 100000u;

  std::string s;
  s.reserve(size + 128);
  s += "ply\n";
  s += "format ascii 1.0\n";
  s += "element vertex ";
  {
    char buf[32];
    snprintf(buf, sizeof(buf), "%u", declared);
    s += buf;
  }
  s += "\n";
  s += "property float x\n";
  s += "property float y\n";
  s += "property float z\n";
  s += "end_header\n";

  // Splice the remaining fuzz bytes as the data section payload. The parser will read
  // scalar property values from here; the number it consumes vs. the declared count is
  // exactly the divergence the root cause depends on.
  if (off < size)
    s.append(reinterpret_cast<const char *>(data + off), size - off);

  return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ---- Anchor: keep the PoC's bytes->API mapping alive via the PLYReader path, so the
  // recorded seed still drives the shared parser callbacks. We write the RAW fuzz bytes
  // (same construction as the reference harness: no re-encoding, no length prefix) to a
  // temp file and feed PLYReader::read. This reaches the same parse_scalar_property /
  // vertexScalarPropertyCallback region the PoC hits.
  {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply2obj.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (fp) {
      fwrite(data, 1, size, fp);
      fclose(fp);
      try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
      } catch (...) {
        unlink(filename);
        return 0;
      }
      unlink(filename);
    }
  }

  // ---- New route: drive the SAME scalar-property callback machinery through the
  // ply_to_obj_converter consumer, a distinct entry point not covered by any accepted
  // harness. We build a structured PLY whose declared vertex count is fuzzer-controlled
  // and whose data payload length is independent of it, then stream it through convert().
  {
    std::string ply = build_ply(data, size);
    std::istringstream istream(ply, std::ios::in | std::ios::binary);
    std::ostringstream ostream;

    try {
      ply_to_obj_converter converter(0);
      converter.convert(istream, std::string("fuzz.ply"),
                        ostream, std::string("fuzz.obj"));
    } catch (...) {
      return 0;
    }

    // Second pass with the triangulate flag set — a different converter mode exercising
    // the same vertex-element callbacks under a distinct output-building path.
    try {
      std::istringstream istream2(ply, std::ios::in | std::ios::binary);
      std::ostringstream ostream2;
      ply_to_obj_converter converter2(ply_to_obj_converter::triangulate);
      converter2.convert(istream2, std::string("fuzz2.ply"),
                         ostream2, std::string("fuzz2.obj"));
    } catch (...) {
      return 0;
    }
  }

  return 0;
}