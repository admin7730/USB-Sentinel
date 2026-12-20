namespace Sentinel;

public record Violation(string[] Ids, bool Started);
public static class ConnectionCheck
{
    public static Violation Assess(NativeUsbPolicy original, IEnumerable<Device> live)
    {
        var suspects = live.Where(d => d.Origin is Origin.ExternalCandidate or Origin.Unresolved &&
            !original.Fingerprints.Contains(d.Fingerprint)).ToArray();
        return new(suspects.Select(d => d.Root.Id).Distinct(StringComparer.OrdinalIgnoreCase).Order().ToArray(),
            suspects.Any(d => (d.Root.Status & 8) != 0 || d.Children.Any(c => (c.Status & 8) != 0)));
    }
}

