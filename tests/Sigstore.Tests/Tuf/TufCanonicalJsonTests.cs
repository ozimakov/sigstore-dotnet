using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Sigstore.Tuf;

namespace Sigstore.Tests.Tuf;

public class TufCanonicalJsonTests
{
    [Fact]
    public void EncodeSigned_ProducesValidCanonicalJson()
    {
        string json = """{"b":"two","a":"one"}""";
        JsonDocument doc = JsonDocument.Parse(json);
        byte[] canonical = TufCanonicalJson.EncodeSigned(doc.RootElement);
        string result = Encoding.UTF8.GetString(canonical);
        // Keys must be sorted, strings must be quoted
        Assert.Equal("""{"a":"one","b":"two"}""", result);
    }

    [Fact]
    public void EncodeSigned_HandlesNestedObjects()
    {
        string json = """{"z":{"b":2,"a":1},"a":"x"}""";
        JsonDocument doc = JsonDocument.Parse(json);
        byte[] canonical = TufCanonicalJson.EncodeSigned(doc.RootElement);
        string result = Encoding.UTF8.GetString(canonical);
        Assert.Equal("""{"a":"x","z":{"a":1,"b":2}}""", result);
    }
}
