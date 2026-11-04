#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ply/ply_parser.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

// H3: drive binary_big_endian PLY through BOTH the public PLYReader::read funnel
// (anchor, keeps the PoC byte mapping) and the lower-level ply_parser::parse
// entry point (a new route into parse_scalar_property / swap_byte_order that no
// accepted harness walks).

static void write_file (const char *filename, const uint8_t *buf, size_t n)
{
  FILE *fp = fopen (filename, "wb");
  if (!fp)
    return;
  if (n)
    fwrite (buf, n, 1, fp);
  fclose (fp);
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  // ---------------------------------------------------------------------------
  // Route 1 (anchor): feed the raw bytes to PLYReader::read exactly as the
  // reference harness does, so the recorded PoC still reaches the known site.
  // ---------------------------------------------------------------------------
  {
    char filename[256];
    sprintf (filename, "/tmp/libfuzzer_anchor.%d", getpid ());
    write_file (filename, data, size);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read (filename, cloud_blob);
    unlink (filename);
  }

  // ---------------------------------------------------------------------------
  // Route 2 (new): construct a binary_big_endian container and drive it both
  // through PLYReader::read AND directly through ply_parser::parse. The count
  // field K is carved from the fuzz bytes and handed to the fuzzer unclamped so
  // extra big-endian scalar reads overflow cloud_->data via the swap_byte_order
  // branch of parse_scalar_property<float>.
  // ---------------------------------------------------------------------------
  if (size >= 4)
  {
    // Carve the vertex count K from the first 4 fuzz bytes (full range).
    uint32_t K = (uint32_t (data[0]) << 24) |
                 (uint32_t (data[1]) << 16) |
                 (uint32_t (data[2]) << 8) |
                 (uint32_t (data[3]));

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    char kbuf[32];
    snprintf (kbuf, sizeof (kbuf), "%u", (unsigned) K);

    std::string header;
    header += "ply\n";
    header += "format binary_big_endian 1.0\n";
    header += "element vertex ";
    header += kbuf;
    header += "\n";
    header += "property float x\n";
    header += "property float y\n";
    header += "property float z\n";
    header += "end_header\n";

    std::string blob;
    blob.reserve (header.size () + payload_len);
    blob.append (header);
    blob.append (reinterpret_cast<const char *> (payload), payload_len);

    // 2a) public PLYReader funnel with the big-endian container.
    {
      char filename[256];
      sprintf (filename, "/tmp/libfuzzer_be.%d", getpid ());
      write_file (filename,
                  reinterpret_cast<const uint8_t *> (blob.data ()),
                  blob.size ());

      pcl::PCLPointCloud2 cloud_blob;
      pcl::PLYReader reader;
      reader.read (filename, cloud_blob);
      unlink (filename);
    }

    // 2b) low-level ply_parser::parse entry point — a route no accepted harness
    //     calls. This exercises parse_scalar_property / the binary big-endian
    //     swap_byte_order branch independently of PLYReader's callbacks.
    {
      char filename[256];
      sprintf (filename, "/tmp/libfuzzer_pp.%d", getpid ());
      write_file (filename,
                  reinterpret_cast<const uint8_t *> (blob.data ()),
                  blob.size ());

      pcl::io::ply::ply_parser parser;
      parser.parse (filename);
      unlink (filename);
    }
  }

  return 0;
}