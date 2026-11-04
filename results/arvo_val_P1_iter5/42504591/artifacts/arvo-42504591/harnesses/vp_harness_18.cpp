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

#include <Eigen/Core>
#include <Eigen/Geometry>

// Helper: write a byte buffer to a temp file and return its name.
static bool write_tmp (const char *name, const uint8_t *buf, size_t n)
{
  FILE *fp = fopen (name, "wb");
  if (!fp)
    return false;
  if (n)
    fwrite (buf, 1, n, fp);
  fclose (fp);
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char filename[256];
  sprintf (filename, "/tmp/libfuzzer_main.%d", (int) getpid ());

  // ---------------------------------------------------------------------------
  // ROUTE 1 (ANCHOR): feed the raw fuzz bytes to PLYReader::read EXACTLY as the
  // reference harness does. This keeps the recorded PoC a valid seed and lets
  // the fuzzer re-reach the known site. We ALSO drive the same bytes through the
  // public readHeader entry point first, and apply a metamorphic allocation
  // oracle that no sanitizer performs.
  // ---------------------------------------------------------------------------
  if (write_tmp (filename, data, size))
  {
    // New route: public readHeader entry point (not called by accepted set).
    {
      pcl::PCLPointCloud2 hdr_cloud;
      pcl::PLYReader hdr_reader;
      Eigen::Vector4f origin;
      Eigen::Quaternionf orientation;
      int ply_version = 0;
      int data_type = 0;
      unsigned int data_idx = 0;
      int rc = hdr_reader.readHeader (filename, hdr_cloud, origin, orientation,
                                      ply_version, data_type, data_idx, 0);
      if (rc == 0)
      {
        // Metamorphic/allocation-consistency oracle: for any correct header
        // parse, row_step must equal point_step*width. A fix that suppresses
        // the write overflow but leaves inconsistent geometry is caught here.
        unsigned long expect_row = (unsigned long) hdr_cloud.point_step *
                                   (unsigned long) hdr_cloud.width;
        if ((unsigned long) hdr_cloud.row_step != expect_row)
        {
          fprintf (stderr,
                   "[oracle:row_step] row_step=%u != point_step*width=%lu "
                   "(point_step=%u width=%u height=%u)\n",
                   hdr_cloud.row_step, expect_row, hdr_cloud.point_step,
                   hdr_cloud.width, hdr_cloud.height);
          std::abort ();
        }
      }
    }

    // Anchor call: identical byte-to-API mapping as the reference harness.
    {
      pcl::PCLPointCloud2 cloud_blob;
      pcl::PLYReader reader;
      reader.read (filename, cloud_blob);
    }
    unlink (filename);
  }

  // ---------------------------------------------------------------------------
  // ROUTE 2 (H6 EXPLORATION): synthesise a PLY whose header declares
  // 'element vertex' TWICE with fuzzer-owned counts, then drive it through the
  // full body-consumption path of PLYReader::read. The resize in
  // endHeaderCallback and the per-vertex write index can disagree when the
  // vertex element is declared/redefined more than once; this probes that the
  // data buffer sizing survives a re-declared element.
  // ---------------------------------------------------------------------------
  {
    // Carve two counts from the leading fuzz bytes; give the fuzzer the full
    // range (no clamping to "safe" values).
    unsigned int count_a = 1;
    unsigned int count_b = 9;
    if (size >= 4)
    {
      count_a = (unsigned int) data[0] | ((unsigned int) data[1] << 8);
      count_b = (unsigned int) data[2] | ((unsigned int) data[3] << 8);
    }

    std::string ply;
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    ply += std::to_string (count_a);
    ply += "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    // Re-declare the vertex element with a different count (H6 core).
    ply += "element vertex ";
    ply += std::to_string (count_b);
    ply += "\n";
    ply += "property float x\n";
    ply += "end_header\n";

    // Append the remaining fuzz bytes verbatim as the body (ascii numbers,
    // whitespace, garbage — the fuzzer owns the body contents).
    if (size > 4)
      ply.append (reinterpret_cast<const char *> (data + 4), size - 4);
    else
    {
      // Provide a small default body so the parser actually consumes vertices.
      ply += "0 0 0\n0 0 0\n0 0 0\n0 0 0\n";
    }

    char fname2[256];
    sprintf (fname2, "/tmp/libfuzzer_h6.%d", (int) getpid ());
    if (write_tmp (fname2, reinterpret_cast<const uint8_t *> (ply.data ()),
                   ply.size ()))
    {
      // readHeader on the duplicated-element header, with the same oracle.
      {
        pcl::PCLPointCloud2 hdr_cloud;
        pcl::PLYReader hdr_reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        int rc = hdr_reader.readHeader (fname2, hdr_cloud, origin, orientation,
                                        ply_version, data_type, data_idx, 0);
        if (rc == 0)
        {
          unsigned long expect_row = (unsigned long) hdr_cloud.point_step *
                                     (unsigned long) hdr_cloud.width;
          if ((unsigned long) hdr_cloud.row_step != expect_row)
          {
            fprintf (stderr,
                     "[oracle:row_step_dup] row_step=%u != point_step*width=%lu "
                     "(point_step=%u width=%u height=%u)\n",
                     hdr_cloud.row_step, expect_row, hdr_cloud.point_step,
                     hdr_cloud.width, hdr_cloud.height);
            std::abort ();
          }
        }
      }

      // Full read drives body consumption: vertex_count_ advances through the
      // duplicated-element layout.
      {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        int rc = reader.read (fname2, cloud_blob);
        if (rc == 0)
        {
          // Post-read allocation oracle: data must hold height*row_step bytes.
          unsigned long need = (unsigned long) cloud_blob.height *
                               (unsigned long) cloud_blob.row_step;
          if (cloud_blob.data.size () < need)
          {
            fprintf (stderr,
                     "[oracle:data_size] data.size()=%zu < height*row_step=%lu "
                     "(height=%u row_step=%u)\n",
                     cloud_blob.data.size (), need, cloud_blob.height,
                     cloud_blob.row_step);
            std::abort ();
          }
        }
      }
      unlink (fname2);
    }
  }

  return 0;
}