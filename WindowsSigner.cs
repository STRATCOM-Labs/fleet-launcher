// Trusted Windows operator component. Source only. This type has no worker RPC,
// signing-bytes method, key creation/import path or secret-bearing public output.
using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Fleet.Operator
{
    internal sealed class WindowsSigner
    {
        private readonly SecurityIdentifier principal;
        private readonly string keyName, version;
        private readonly long application;
        private readonly Func<bool> current;
        private readonly Func<CngKey, bool> enrolled;

        // Bind once inside the independently authenticated operator. The two
        // checks come from its protected policy and original key receipt.
        internal WindowsSigner(SecurityIdentifier principal, SecurityIdentifier worker,
            SecurityIdentifier owner, string keyName, string version, long application,
            Func<bool> current, Func<CngKey, bool> enrolled)
        {
            Require(principal != null && owner != null && worker != null &&
                !principal.Equals(worker) && !owner.Equals(worker) && !owner.Equals(principal));
            Require(application > 0 && !String.IsNullOrWhiteSpace(keyName) &&
                !String.IsNullOrWhiteSpace(version) && current != null && enrolled != null);
            this.principal = principal;
            this.keyName = keyName;
            this.version = version;
            this.application = application;
            this.current = current;
            this.enrolled = enrolled;
            DemandOperator();
        }

        private static void Require(bool valid)
        {
            if (!valid) throw new InvalidOperationException("held");
        }

        private void DemandOperator()
        {
            using (var impersonated = WindowsIdentity.GetCurrent(true))
            {
                Require(impersonated == null);
            }
            using (var identity = WindowsIdentity.GetCurrent())
            {
                Require(identity.IsAuthenticated && principal.Equals(identity.User) && current());
            }
        }

        private static string Encode(byte[] data)
        {
            return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        // Opaque to the JS caller. Only the operator's in-process installation
        // exchange consumes this value. Never serialize it or report it.
        internal sealed class Assertion : IDisposable
        {
            private byte[] value;
            internal Assertion(byte[] value) { this.value = value; }
            internal void Consume(Action<byte[]> exchange)
            {
                byte[] bytes = System.Threading.Interlocked.Exchange(ref value, null);
                Require(bytes != null);
                try { exchange(bytes); }
                finally { Array.Clear(bytes, 0, bytes.Length); }
            }
            public void Dispose()
            {
                byte[] bytes = System.Threading.Interlocked.Exchange(ref value, null);
                if (bytes != null) Array.Clear(bytes, 0, bytes.Length);
            }
        }

        internal Assertion SignAssertion(string keyVersion, long appId, long issued,
            long expires, Func<bool> finalGuard)
        {
            DemandOperator();
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Require(appId == application && keyVersion == version && issued >= now - 90 &&
                issued <= now && expires > now && expires <= now + 300 && finalGuard != null);
            var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
            using (var key = CngKey.Open(keyName, provider,
                CngKeyOpenOptions.MachineKey | CngKeyOpenOptions.Silent))
            {
                Require(key.IsMachineKey && key.Provider == provider && key.Algorithm == CngAlgorithm.Rsa &&
                    key.KeySize >= 2048 && key.KeyUsage == CngKeyUsages.Signing &&
                    key.ExportPolicy == CngExportPolicies.None && enrolled(key));
                using (var rsa = new RSACng(key))
                {
                    string claims = String.Format(CultureInfo.InvariantCulture,
                        "{{\"iat\":{0},\"exp\":{1},\"iss\":\"{2}\"}}", issued, expires, appId);
                    string prefix = Encode(Encoding.ASCII.GetBytes("{\"alg\":\"RS256\",\"typ\":\"JWT\"}"))
                        + "." + Encode(Encoding.ASCII.GetBytes(claims));
                    byte[] data = Encoding.ASCII.GetBytes(prefix);
                    DemandOperator();
                    Require(DateTimeOffset.UtcNow.ToUnixTimeSeconds() < expires && finalGuard());
                    byte[] signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    try
                    {
                        DemandOperator();
                        return new Assertion(Encoding.ASCII.GetBytes(prefix + "." + Encode(signature)));
                    }
                    finally { Array.Clear(signature, 0, signature.Length); }
                }
            }
        }
    }
}
