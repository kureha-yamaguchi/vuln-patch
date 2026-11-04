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

// H1: duplicate 'property uchar alpha' after a full RGB triple.
//
// Root cause: PLYReader::amendProperty("rgb","rgba",UINT32) is invoked by the
// uchar alpha scalarPropertyDefinitionCallback. It assumes a field named "rgb"
// is present in cloud_->fields (appended only when red/diffuse_red was seen).
// After the FIRST alpha renames rgb->rgba, a SECOND alpha line again searches
// for "rgb" via a reverse iterator, finds nothing, and dereferences rend(),
// giving a heap-buffer-overflow READ before fields.begin().
//
// This harness builds the PLY container itself: fixed magic/version and a vertex
// element whose color property lines (and body) come from the fuzz bytes, so the
// fuzzer starts inside the right dialect. We deliberately emit TWO alpha lines
// after an RGB triple to exercise the second-lookup assumption the PoC-only fix
// (reject alpha-before-red) would miss.

static void write_line(std::string &hdr, const char *s) {
  hdr += s;
  hdr += '\n';
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a few controlling bytes from the front; hand the rest to the body.
  // Give libFuzzer full range of these control bytes (no clamping to "safe").
  if (size < 4)
    return 0;

  const uint8_t c_order   = data[0];  // whether red/green/blue precede alpha
  const uint8_t c_count   = data[1];  // vertex count selector
  const uint8_t c_extra   = data[2];  // extra alpha / diffuse variations
  const uint8_t c_fmt     = data[3];  // body length / format jitter

  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;

  // Vertex count: keep small-ish but let the fuzzer pick it.
  unsigned vcount = (unsigned)c_count % 8u;

  std::string hdr;
  hdr += "ply\n";
  hdr += "format ascii 1.0\n";

  char buf[64];
  std::snprintf(buf, sizeof(buf), "element vertex %u", vcount);
  write_line(hdr, buf);

  // Order controls whether an rgb field gets appended before alpha.
  // Bit 0: declare red; bit 1: green; bit 2: blue; always declare two alphas.
  if (c_order & 0x01) write_line(hdr, "property uchar red");
  if (c_order & 0x02) write_line(hdr, "property uchar green");
  if (c_order & 0x04) write_line(hdr, "property uchar blue");

  // The RGB triple present by default when the low bits select it; optionally
  // use diffuse_* dialect to exercise the H6-adjacent naming path too.
  if (c_extra & 0x01) {
    write_line(hdr, "property uchar diffuse_red");
    write_line(hdr, "property uchar diffuse_green");
    write_line(hdr, "property uchar diffuse_blue");
  }

  // The crux: two alpha declarations. First renames rgb->rgba; the second
  // re-searches for "rgb" that no longer exists -> rend() dereference.
  write_line(hdr, "property uchar alpha");
  write_line(hdr, "property uchar alpha");

  // Optionally a third alpha to pile more lookups on the stale state.
  if (c_extra & 0x02)
    write_line(hdr, "property uchar alpha");

  write_line(hdr, "end_header");

  // Body: emit vcount lines, each with as many uchar fields as declared.
  // Count declared scalar properties to size each ascii row.
  unsigned nprops = 0;
  if (c_order & 0x01) nprops++;
  if (c_order & 0x02) nprops++;
  if (c_order & 0x04) nprops++;
  if (c_extra & 0x01) nprops += 3;
  nprops += 2;                     // the two alphas
  if (c_extra & 0x02) nprops += 1; // optional third alpha

  std::string body;
  size_t pidx = 0;
  for (unsigned v = 0; v < vcount; ++v) {
    for (unsigned p = 0; p < nprops; ++p) {
      unsigned val;
      if (pidx < payload_len)
        val = payload[pidx++];
      else
        val = (unsigned)((c_fmt + p + v) & 0xFF);
      char nb[8];
      std::snprintf(nb, sizeof(nb), "%u", val % 256u);
      body += nb;
      if (p + 1 < nprops) body += ' ';
    }
    body += '\n';
  }

  std::string full = hdr + body;

  // Write to a temp file (PLYReader::read works on a filename). Same
  // bytes-to-API mapping as the reference harness, but the bytes we feed are
  // the constructed container splicing the fuzz-controlled fields.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h1.%d", (int)getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(full.data(), 1, full.size(), fp);
  std::fclose(fp);

  // Drive the real public API into readHeader -> parse ->
  // parse_scalar_property_definition -> scalarPropertyDefinitionCallback ->
  // amendProperty, exercising the duplicate-alpha lookup.
  pcl::PCLPointCloud2 cloud_blob;
  pcl::PLYReader reader;
  reader.read(filename, cloud_blob);

  unlink(filename);
  return 0;
}