#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <Eigen/Geometry>

// Write bytes to a temp file (PLYReader reads by filename only).
static bool write_temp (const char *path, const uint8_t *data, size_t size)
{
    FILE *fp = fopen (path, "wb");
    if (!fp)
        return false;
    if (size)
        fwrite (data, 1, size, fp);
    fclose (fp);
    return true;
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    if (size == 0 || size > (1u << 20))
        return 0;

    char filename[256];
    snprintf (filename, sizeof (filename), "/tmp/libfuzzer_plyh.%d", (int) getpid ());

    if (!write_temp (filename, data, size))
        return 0;

    const std::string fname (filename);

    // -------------------------------------------------------------------
    // NEW ROUTE (not taken by the accepted set): drive the bytes through
    // PLYReader::readHeader() FIRST. readHeader walks the whole header,
    // parses 'element vertex N' / 'property ...' via pcl::console::parse and
    // the ply_parser header callbacks, and SIZES cloud.data from the
    // header-declared dimensions. The body-parsing scalar callbacks are not
    // invoked here, so on the FIXED build this path runs to completion and
    // the fuzzer can explore header-parsing state before the anchored read().
    // -------------------------------------------------------------------
    long long header_point_step = -1;
    long long header_width      = -1;
    long long header_height     = -1;
    long long header_data_size  = -1;
    bool header_ok = false;

    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_hdr;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero ();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity ();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int ret = -1;
        try
        {
            ret = reader.readHeader (fname, cloud_hdr, origin, orientation,
                                     ply_version, data_type, data_idx, 0);
        }
        catch (...)
        {
            ret = -1;
        }

        if (ret == 0)
        {
            header_ok = true;
            header_point_step = (long long) cloud_hdr.point_step;
            header_width      = (long long) cloud_hdr.width;
            header_height     = (long long) cloud_hdr.height;
            header_data_size  = (long long) cloud_hdr.data.size ();
        }
    }

    // -------------------------------------------------------------------
    // ORACLE (a check no sanitizer performs): any correct allocation must
    // satisfy  data.size() >= point_step * width * height  once the header
    // has been parsed. This is the exact invariant the overflow violates --
    // the write index can reach point_step*width + offset, and if the buffer
    // was sized smaller than point_step*width*height the body parser will
    // overrun it. Report a genuine disagreement before the anchored read().
    // Guard against overflow in the multiply and against the (legal) 0 case.
    // -------------------------------------------------------------------
    if (header_ok && header_point_step > 0 && header_width >= 0 && header_height >= 0)
    {
        // Compute need = point_step * width * height with overflow guard.
        long long need = -1;
        if (header_width != 0 && header_height != 0)
        {
            long long wh = header_width * header_height;
            if (header_width != 0 && wh / header_width == header_height) // no mul overflow
            {
                long long ps_wh = header_point_step * wh;
                if (wh != 0 && ps_wh / wh == header_point_step)          // no mul overflow
                    need = ps_wh;
            }
        }
        else
        {
            need = 0;
        }

        if (need >= 0 && header_data_size >= 0 && header_data_size < need)
        {
            fprintf (stderr,
                     "[oracle:ply-header-undersized] data.size()=%lld < "
                     "point_step(%lld)*width(%lld)*height(%lld)=%lld\n",
                     header_data_size, header_point_step, header_width,
                     header_height, need);
            std::abort ();
        }
    }

    // -------------------------------------------------------------------
    // ANCHOR: now take the PoC's own public one-shot entry point, read(),
    // on the SAME bytes. On the vulnerable build this reproduces the body
    // callback overflow; on the fixed build it returns and the harness is
    // already past the new header route above.
    // -------------------------------------------------------------------
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        try
        {
            reader.read (fname, cloud_blob);
        }
        catch (...)
        {
            // library-level rejection: fine.
        }

        // If the full read reported dimensions, cross-check consistency with
        // the header-only parse of the identical bytes: a correct reader must
        // not disagree with itself about the declared layout.
        if (header_ok && cloud_blob.point_step != 0)
        {
            if ((long long) cloud_blob.point_step != header_point_step &&
                header_point_step > 0)
            {
                fprintf (stderr,
                         "[oracle:ply-pointstep-mismatch] readHeader=%lld "
                         "read=%u for identical bytes\n",
                         header_point_step, cloud_blob.point_step);
                std::abort ();
            }

            // A successfully read cloud must also honour the size invariant.
            long long ps = (long long) cloud_blob.point_step;
            long long w  = (long long) cloud_blob.width;
            long long h  = (long long) cloud_blob.height;
            long long ds = (long long) cloud_blob.data.size ();
            if (ps > 0 && w > 0 && h > 0)
            {
                long long wh = w * h;
                if (wh / w == h)
                {
                    long long need = ps * wh;
                    if (need / wh == ps && ds < need)
                    {
                        fprintf (stderr,
                                 "[oracle:ply-read-undersized] data.size()=%lld < "
                                 "point_step*width*height=%lld\n", ds, need);
                        std::abort ();
                    }
                }
            }
        }

        // Exercise a project function NOT in the accepted set: convert the
        // parsed PCLPointCloud2 to a typed cloud via pcl::fromPCLPointCloud2.
        // This re-walks cloud.data field-by-field and is a distinct consumer
        // of the same (possibly mis-sized) buffer.
        if (!cloud_blob.data.empty () && cloud_blob.point_step != 0)
        {
            try
            {
                pcl::PointCloud<pcl::PointXYZ> typed;
                pcl::fromPCLPointCloud2 (cloud_blob, typed);
            }
            catch (...)
            {
            }
        }
    }

    unlink (filename);
    return 0;
}