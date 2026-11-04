#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

// H3: reach pcl::PLYReader::vertexScalarPropertyCallback<int> (and other
// integer instantiations) via an ASCII PLY whose vertex element declares
// INTEGER-typed scalar properties (property int / property uchar / ...).
//
// Root cause: vertexScalarPropertyCallback<Scalar> memcpy's sizeof(Scalar)
// bytes at vertex_count_ * point_step + vertex_offset_before_ into a
// cloud_->data buffer that was sized from the (unvalidated) header vertex
// count. When the number of scalar values fed by the parser exceeds what the
// buffer was sized for -- or when the per-point layout/offset math diverges
// from the allocation -- the write runs past the buffer end.
//
// The recorded PoC uses `property float32 ...`; this harness instead forces
// the INTEGER templated callbacks (int32/uint8/...) whose distinct sizeof and
// offset arithmetic form a parallel, separately-patched copy of the same
// unbounded memcpy. The fuzzer owns the declared vertex count and all the
// data rows, so it can drive the declared-count-vs-actual-values mismatch.
//
// Route: PLYReader::read (new entry different only in dialect bytes). We build
// the integer-typed container in-harness and splice fuzz bytes into the count
// field and the data section.

static void write_file(const char *fn, const std::string &s) {
  FILE *fp = fopen(fn, "wb");
  if (!fp) return;
  fwrite(s.data(), 1, s.size(), fp);
  fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve a vertex count from the first bytes; give the fuzzer the whole
  // 16-bit range (do NOT clamp to a "safe" value). The declared count is what
  // sizes cloud_->data; the actual number of rows below may diverge.
  unsigned declared = (unsigned)data[0] | ((unsigned)data[1] << 8);

  // Carve a selector choosing which integer property layout to emit.
  unsigned sel = data[2];

  const uint8_t *payload = data + 3;
  size_t payload_len = size - 3;

  // Build an ASCII PLY header whose vertex element declares integer scalar
  // properties. These dispatch to vertexScalarPropertyCallback<int> /
  // <unsigned char> / etc. -- the integer instantiations H3 targets.
  std::string ply;
  ply += "ply\n";
  ply += "format ascii 1.0\n";
  ply += "element vertex ";
  ply += std::to_string(declared);
  ply += "\n";

  switch (sel & 0x7) {
    case 0:
      ply += "property int x\n";
      ply += "property int y\n";
      ply += "property int z\n";
      break;
    case 1:
      ply += "property uchar x\n";
      ply += "property uchar y\n";
      ply += "property uchar z\n";
      break;
    case 2:
      ply += "property int32 x\n";
      ply += "property uint8 y\n";
      break;
    case 3:
      ply += "property short x\n";
      ply += "property ushort y\n";
      ply += "property int z\n";
      break;
    case 4:
      ply += "property uint x\n";
      ply += "property char y\n";
      break;
    case 5:
      ply += "property int x\n";
      break;
    case 6:
      ply += "property uchar x\n";
      ply += "property int32 y\n";
      ply += "property uint z\n";
      ply += "property short w\n";
      break;
    default:
      ply += "property int x\n";
      ply += "property int y\n";
      break;
  }
  ply += "end_header\n";

  // Append the fuzz payload verbatim as the ASCII data section. The parser
  // reads whitespace-separated integer tokens from here and feeds each to the
  // integer vertexScalarPropertyCallback. The number of tokens present can be
  // anything the fuzzer makes it, independent of the declared vertex count.
  //
  // We also inject some separators so raw fuzz bytes still tokenize into
  // numbers frequently, but we keep the bytes themselves (anchor mapping:
  // same bytes, no re-encoding) so the seeded PoC remains meaningful.
  ply.reserve(ply.size() + payload_len + 1);
  for (size_t i = 0; i < payload_len; ++i) {
    char c = (char)payload[i];
    ply += c;
  }
  ply += "\n";

  char filename[256];
  sprintf(filename, "/tmp/libfuzzer_h3.%d", (int)getpid());
  write_file(filename, ply);

  try {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    // Route into readHeader -> parse -> parse_scalar_property<int/...> ->
    // vertexScalarPropertyCallback<int/...> with integer instantiations.
    reader.read(filename, cloud_blob);
  } catch (...) {
    unlink(filename);
    return 0;
  }

  unlink(filename);
  return 0;
}