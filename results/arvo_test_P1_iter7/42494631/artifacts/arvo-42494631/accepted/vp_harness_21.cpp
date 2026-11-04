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

// H10: drive PLYReader::readHeader on malformed headers so that the
// parser's warning/error reporting path (which builds a message from
// file-controlled element/property names and routes it through
// pcl::console::print) is exercised. We stay in the HEADER definition
// stage: we deliberately do NOT emit a valid face/vertex_indices list
// body, so the body/list-content callbacks (the unrelated
// container-overflow in vertexListPropertyContentCallback) are never
// reached. The bytes carve format and property/element tokens, so the
// fuzzer can mutate the header fields directly (including printf
// metacharacters like %s / %n embedded in property names), while the
// container shape is fixed by the harness.

static void ensure_init()
{
  static bool done = false;
  if (!done) {
    // Enable verbose so console::print is not short-circuited by the
    // verbosity gate (isVerbosityLevelEnabled). Warning/error messages
    // built from file-derived strings then actually reach the printer.
    pcl::console::setVerbosityLevel (pcl::console::L_VERBOSE);
    done = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  ensure_init();

  if (size < 4)
    return 0;

  // Carve a few control bytes that select how we corrupt the header.
  const uint8_t ctrl = data[0];
  const size_t payload_off = 1;
  const uint8_t *payload = data + payload_off;
  const size_t payload_len = size - payload_off;

  // We want a header-stage-only parse. Build a PLY header whose
  // property/element names carry raw fuzz bytes. The magic + format
  // framing is fixed so the parser commits to the PLY dialect, but the
  // content that feeds the warning/error message (and thus console::print)
  // is file-derived.

  std::string doc;
  doc.reserve(payload_len + 128);

  doc += "ply\n";

  // Format line: let a control bit choose between a valid-ish ascii line
  // and a corrupted one (unknown/garbled format token). A bad format line
  // drives the "problem parsing header" error path (readHeader ->
  // PCL_ERROR -> console::print stream variant).
  if (ctrl & 0x01) {
    // Corrupt format token carved from payload.
    doc += "format ";
    // Splice a chunk of payload directly as the format specifier.
    size_t ftok = payload_len < 24 ? payload_len : 24;
    doc.append(reinterpret_cast<const char*>(payload), ftok);
    doc += " 1.0\n";
  } else {
    doc += "format ascii 1.0\n";
  }

  // An element vertex block with a small count. Keep count tiny so even if
  // any body parsing occurs it is minimal; but we will NOT provide a
  // matching body for list properties.
  doc += "element vertex 0\n";

  // Scalar property definitions. These go through
  // parse_scalar_property_definition, and if the scalar type/name is
  // unhandled the warning_callback builds a message from the
  // (file-derived) property + element names. Splice fuzz bytes into the
  // property name and type token.
  {
    // Property type token carved from payload (may be an unknown type,
    // exercising the "is not handled" warning path).
    size_t n = payload_len;
    size_t tlen = n < 12 ? n : 12;
    std::string type_tok;
    if (tlen > 0)
      type_tok.assign(reinterpret_cast<const char*>(payload), tlen);
    else
      type_tok = "uchar";

    // Property name carved from the remainder of payload. This is the
    // string most likely to flow into the warning message. It may contain
    // printf metacharacters.
    std::string name_tok;
    if (n > tlen)
      name_tok.assign(reinterpret_cast<const char*>(payload + tlen),
                      (n - tlen) < 40 ? (n - tlen) : 40);
    else
      name_tok = "alpha";

    // Sanitize newlines out of the tokens so they stay on one header line
    // (keeping the structure a single property declaration, not a smuggled
    // body line).
    for (char &c : type_tok) if (c == '\n' || c == '\r') c = '_';
    for (char &c : name_tok) if (c == '\n' || c == '\r') c = '_';

    doc += "property ";
    doc += type_tok;
    doc += ' ';
    doc += name_tok;
    doc += '\n';
  }

  // Optionally add a second property line that declares an alpha-style
  // field with an unusual type token, another route through the scalar
  // definition callback + warning path.
  if (ctrl & 0x02) {
    doc += "property uchar alpha\n";
  }

  // Deliberately close the header. We keep vertex count at 0 and declare
  // NO face element / vertex_indices list, so no list-content body is
  // parsed (steering away from vertexListPropertyContentCallback).
  doc += "end_header\n";
  // No body data at all (vertex 0, no faces) -> parse stops after header.

  // Write to a temp file (PLYReader public API is file-based) and drive
  // the public readHeader entry point directly, which is the route into
  // this region that exercises the header error/warning -> console::print
  // path without touching the body list stage.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/plyh.%d", (int)getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(doc.data(), 1, doc.size(), fp);
  std::fclose(fp);

  {
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    // Public entry point: readHeader. Reaches parse() ->
    // parse_scalar_property_definition and the warning/error reporting
    // path (console::print) for the corrupted header, before any body
    // list-content stage can run.
    reader.readHeader(std::string(filename), cloud, origin, orientation,
                      ply_version, data_type, data_idx, 0);
  }

  unlink(filename);
  return 0;
}