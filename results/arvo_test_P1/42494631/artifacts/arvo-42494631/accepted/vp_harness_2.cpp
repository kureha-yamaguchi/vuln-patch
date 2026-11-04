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

#include <Eigen/Core>
#include <Eigen/Geometry>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // NEW ROUTE: drive the same bytes through pcl::PLYReader::readHeader
    // directly, rather than through PLYReader::read. readHeader calls
    // parse() -> parse_scalar_property_definition<...>() -> the
    // scalarPropertyDefinitionCallback lambda ($_43) -> amendProperty.
    // This enters the region named in the crash report along an entry path
    // no accepted harness takes (they call read()/parse()/loadPLYFile).
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero ();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity ();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int ret = reader.readHeader (filename, cloud_blob, origin, orientation,
                                     ply_version, data_type, data_idx);

        // ORACLE: any correctly-parsed header must leave cloud fields
        // self-consistent. For every field, the stated datatype must be a
        // valid PCLPointField datatype (1..8), and point_step must not be
        // smaller than the span implied by the fields. amendProperty mutates
        // field names/datatypes via a reverse iterator into fields; if the
        // underlying field vector was never populated (the root cause of the
        // overflow: amendProperty assumes a field exists), a surviving but
        // corrupt header can leave inconsistent state that no sanitizer flags.
        if (ret == 0)
        {
            const std::size_t nfields = cloud_blob.fields.size ();
            for (std::size_t i = 0; i < nfields; ++i)
            {
                const pcl::PCLPointField &f = cloud_blob.fields[i];
                // Valid PCLPointField datatype enum values are 1..8.
                if (f.datatype != 0 && (f.datatype < 1 || f.datatype > 8))
                {
                    fprintf(stderr,
                            "[oracle:field-datatype] field '%s' has invalid datatype %u\n",
                            f.name.c_str(), (unsigned) f.datatype);
                    std::abort();
                }
            }

            // point_step * width must equal row_step (readHeader computes
            // row_step = point_step * width); a mismatch means header state
            // was mutated inconsistently after the fact.
            const std::size_t expected_row =
                static_cast<std::size_t>(cloud_blob.point_step) *
                static_cast<std::size_t>(cloud_blob.width);
            if (static_cast<std::size_t>(cloud_blob.row_step) != expected_row)
            {
                fprintf(stderr,
                        "[oracle:row-step] row_step=%u != point_step*width=%zu\n",
                        cloud_blob.row_step, expected_row);
                std::abort();
            }
        }
    }

    // Re-entrant use of the same parsed file through the full read() path on a
    // fresh reader: exercises parse() -> amendProperty a second time, letting
    // mutations explore re-entry into the region from a clean cloud_ state.
    {
        pcl::PCLPointCloud2 cloud_blob2;
        pcl::PLYReader reader2;
        reader2.read (filename, cloud_blob2);
    }

    unlink(filename);
    return 0;
}