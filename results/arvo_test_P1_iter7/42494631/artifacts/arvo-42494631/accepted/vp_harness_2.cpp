#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <string>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <Eigen/Core>
#include <Eigen/Geometry>

// H3: reach pcl::PLYReader::amendProperty through public entry points OTHER than
// read(file, PCLPointCloud2&) -- namely readHeader(...), read(file, PolygonMesh&),
// and the free function pcl::io::loadPLYFile(file, PCLPointCloud2&).
//
// The root cause: a 'property uchar alpha' line in the vertex element triggers the
// uchar scalarPropertyDefinitionCallback -> amendProperty("rgb","rgba",UINT32),
// which assumes an "rgb" field already exists (only true if red/diffuse_red was
// declared earlier). Without it, the reverse-iterator lookup reaches rend() and
// the following deref reads before fields.begin().
//
// We build the PLY container ourselves so the parser is guaranteed to take the
// vertex/alpha branch, and splice fuzz-controlled bytes into the fields that drive
// the assumption (presence/order of red vs alpha, element counts, dialect, extra
// property names). We give libFuzzer the whole range of the controlling bytes and
// do NOT clamp them to "safe" values.

static bool g_inited = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!g_inited) {
    // nothing global to init for PLYReader; keep hook for parity/future use
    g_inited = true;
  }

  // Carve a few control bytes to shape the header dialect / ordering.
  // Remainder of the buffer is spliced into the header body so the fuzzer can
  // mutate property names, counts, extra lines, etc.
  uint8_t ctl0 = size > 0 ? data[0] : 0;
  uint8_t ctl1 = size > 1 ? data[1] : 0;
  uint8_t ctl2 = size > 2 ? data[2] : 0;

  const uint8_t *payload = (size > 3) ? data + 3 : data;
  size_t payload_size = (size > 3) ? size - 3 : 0;

  // Choose format from a control byte -- let the fuzzer reach all dialects.
  const char *fmt;
  switch (ctl0 % 3) {
    case 0:  fmt = "ascii 1.0"; break;
    case 1:  fmt = "binary_little_endian 1.0"; break;
    default: fmt = "binary_big_endian 1.0"; break;
  }

  // vertex count: fuzz-controlled, but keep a small bound so body parsing stays
  // cheap. The point of this harness is the header/amendProperty branch.
  unsigned vcount = (unsigned)ctl1 % 8;

  // Build the header. The key knob: whether 'red' is declared before 'alpha'.
  // ctl2 bit0: include red/green/blue triple before alpha (0 = alpha-first bug path)
  // ctl2 bit1: use diffuse_red dialect instead of red
  // ctl2 bit2: add a SECOND alpha (H1-style, but reached via this route)
  bool include_rgb   = (ctl2 & 0x1);
  bool diffuse       = (ctl2 & 0x2);
  bool second_alpha  = (ctl2 & 0x4);

  std::string hdr;
  hdr += "ply\n";
  hdr += "format "; hdr += fmt; hdr += "\n";
  hdr += "comment fuzz\n";
  hdr += "element vertex ";
  {
    char num[32];
    snprintf(num, sizeof(num), "%u", vcount);
    hdr += num;
  }
  hdr += "\n";
  hdr += "property float x\n";
  hdr += "property float y\n";
  hdr += "property float z\n";

  if (include_rgb) {
    if (diffuse) {
      hdr += "property uchar diffuse_red\n";
      hdr += "property uchar diffuse_green\n";
      hdr += "property uchar diffuse_blue\n";
    } else {
      hdr += "property uchar red\n";
      hdr += "property uchar green\n";
      hdr += "property uchar blue\n";
    }
  }

  // The dangerous line: uchar alpha in the vertex element.
  hdr += "property uchar alpha\n";
  if (second_alpha)
    hdr += "property uchar alpha\n";

  hdr += "end_header\n";

  // Append fuzz payload as the body (ascii numbers or binary bytes; the library
  // will interpret according to the chosen format). This lets the per-vertex
  // callbacks run too, exercising offsets recorded at definition time.
  std::string file_contents = hdr;
  if (payload_size)
    file_contents.append(reinterpret_cast<const char *>(payload), payload_size);

  // Write to a temp file (PLYReader public entry points take file names).
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/ply_h3.%d", (int)getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(file_contents.data(), 1, file_contents.size(), fp);
  fclose(fp);

  Eigen::Vector4f origin;
  Eigen::Quaternionf orientation;
  int file_version = 0;
  int data_type = 0;
  unsigned int data_offset = 0;

  // Route 1: readHeader -- the most direct public entry point into parse() that
  // the reference harness does NOT call. This reaches amendProperty via the
  // header parse alone.
  {
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud;
    reader.readHeader(filename, cloud, origin, orientation,
                      file_version, data_type, data_offset, 0);
  }

  // Route 2: read into a PolygonMesh -- a different public overload, exercises
  // the full read path (header + body) through a sibling signature.
  {
    pcl::PLYReader reader;
    pcl::PolygonMesh mesh;
    reader.read(filename, mesh);
  }

  // Route 3: the free function loadPLYFile -- yet another public API layered on
  // top of PLYReader::read, confirming the fix (if any) generalises across the
  // wrapper.
  {
    pcl::PCLPointCloud2 cloud2;
    pcl::io::loadPLYFile(filename, cloud2);
  }

  unlink(filename);
  return 0;
}