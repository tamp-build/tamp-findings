using System.Security.Cryptography;

namespace Tamp.Findings.Application.Feeds;

/// <summary>
/// A feed file copied to the temp directory before it is read (TFND-310) — by the sync from its
/// download and by an admin's offline import from the upload, so both reach the parser the same way.
///
/// Streamed, never buffered: the npm archive is ~200 MB and the API pod has 1 GiB of memory. The cap
/// is checked while copying, so an oversized file is refused after writing at most cap + one buffer,
/// not after filling the disk. The temp directory is a 1 GiB emptyDir on the k8s deployment, which is
/// why the feed services also allow only one sync or import at a time. Disposing deletes the file.
/// </summary>
public sealed class StagedFeedFile : IDisposable
{
    private StagedFeedFile(string path, long length, string sha256)
    {
        Path = path;
        Length = length;
        Sha256 = sha256;
    }

    public string Path { get; }
    public long Length { get; }

    /// <summary>Lower-case hex. Goes into the audit entry, so an assessor can tie the data to a file.</summary>
    public string Sha256 { get; }

    public static async Task<StagedFeedFile> StageAsync(Stream source, long maxBytes, string prefix, CancellationToken ct)
    {
        var path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}.tmp");
        var ok = false;
        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long total = 0;
            var buffer = new byte[81920];
            await using (var target = File.Create(path))
            {
                int read;
                while ((read = await source.ReadAsync(buffer, ct)) > 0)
                {
                    total += read;
                    if (total > maxBytes) throw new FeedFileTooLargeException(maxBytes);
                    hash.AppendData(buffer, 0, read);
                    await target.WriteAsync(buffer.AsMemory(0, read), ct);
                }
            }
            ok = true;
            return new StagedFeedFile(path, total, Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant());
        }
        finally
        {
            if (!ok) TryDelete(path);
        }
    }

    public void Dispose() => TryDelete(Path);

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { /* best effort */ } catch (UnauthorizedAccessException) { /* best effort */ }
    }
}

public sealed class FeedFileTooLargeException(long maxBytes)
    : Exception($"The file is larger than the {maxBytes / (1024 * 1024)} MB limit.")
{
    public long MaxBytes { get; } = maxBytes;
}
