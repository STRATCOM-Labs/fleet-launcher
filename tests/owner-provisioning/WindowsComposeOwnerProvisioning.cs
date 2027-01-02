// Optional owner-compartment provisioning source for the protected HOME signer.
// The existing authority supplies every decision and retains the original receipt.
using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using Installation = Fleet.Operator.WindowsComposeInstallation.Installation;
using OriginalKeyReceipt = Fleet.Operator.WindowsComposeInstallation.OriginalKeyReceipt;

namespace Fleet.Operator
{
    internal static partial class WindowsComposeOwnerProvisioning
    {
        internal const string ProviderName = "Microsoft Software Key Storage Provider";
        internal const string PemFormat = "PKCS#1 RSA PRIVATE KEY";
        internal const string HomeProfile = "opencode-go";
        private const int PemLimit = 32 * 1024;
        private const string Held = "held";
        private const string Ready = "ready-for-owner-review";

        [Flags]
        internal enum Controls
        {
            OwnerIngress = 1, NamedPersistence = 2, MachineScope = 4, SigningOnly = 8,
            NonExportable = 16, OperatorSignOnly = 32, WorkerDenied = 64,
            PolicyBeforePersistence = 128, NoOverwrite = 256, ScopedInstallation = 512,
            UnpublishedUntilFinalized = 1024
        }

        internal const Controls ControlsRequired = Controls.OwnerIngress | Controls.NamedPersistence |
            Controls.MachineScope | Controls.SigningOnly | Controls.NonExportable | Controls.OperatorSignOnly |
            Controls.WorkerDenied | Controls.PolicyBeforePersistence | Controls.NoOverwrite | Controls.ScopedInstallation |
            Controls.UnpublishedUntilFinalized;

        // Scope and its time bounds are independently approved and use Unix seconds.
        // None of these inputs contain private key material.
        internal sealed record Scope(string Binding, string Decision, string Machine, string PilotPermit,
            string Owner, string Operator, string Worker, string KeyName, string KeyVersion,
            string PreviousReceipt, Installation Installation, long Issued, long Expires, string ServiceName,
            PrincipalPins Principals, ProviderBindings Bindings);

        internal sealed record PrincipalPins(string Owner, string Operator, string Worker);
        internal sealed record ProviderBindings(string Ingress, string Importer, string Persistence,
            string AccessPolicy, string Platform);
        internal sealed record OwnerIdentity(string Sid, bool Authenticated, bool Impersonating);
        internal sealed record ServiceMapping(string Account, string Sid);

        // These are projections of original authenticated evidence from the existing authority.
        // Artifact and policy pins come from approval. Provider evidence must establish operation of
        // those exact components and controls independently of their own declarations.
        internal sealed record JsReadiness(Scope Original, string Receipt, string State, string Profile,
            PrincipalPins Principals, string Actor, Installation Installation, string KeyVersion, long Issued, long Expires);
        internal sealed record WindowsOperatorEvidence(Scope Original, string Receipt, string Machine,
            string OwnerSid, string OperatorSid, string WorkerSid, string Account, int Session,
            bool Authenticated, bool Impersonating, bool Interactive, long Issued, long Expires);
        internal sealed record ProviderEvidence(Scope Original, string Receipt, string Machine, string KeyName,
            string KeyVersion, string Name, string Format, ProviderBindings Bindings, Controls Controls,
            long Issued, long Expires);
        internal sealed record Attestation(Scope Original, JsReadiness Js, WindowsOperatorEvidence Windows,
            ProviderEvidence Provider, bool Authenticated, bool SignatureVerified, bool Independent,
            long Issued, long Expires, CancellationToken Withdrawal);

        internal sealed record ImportApproval(Attestation Readiness, Scope Original, string AppFingerprint,
            string PilotPermit, string PilotDecision, string PilotReceipt, bool PilotConsumed,
            bool Authenticated, bool SignatureVerified, bool Independent, bool PredecessorFenced, long Issued, long Expires);

        internal sealed record Reservation(ImportApproval Approval, string Receipt, bool Durable, bool Exclusive);

        internal sealed record PersistedKey(Reservation Reservation, string Machine, string Name,
            string UniqueName, string Provider, string Fingerprint, Controls Controls,
            bool Independent, bool RetainedPolicy);

        internal sealed record Retained(Reservation Reservation, PersistedKey Key, string Receipt,
            bool Durable, bool Independent);

        internal sealed record Handoff(OriginalKeyReceipt Key, Installation Installation);
        internal sealed record InputFile(uint Volume, ulong File, long Length, uint Links, uint Attributes);
        internal sealed record PendingPolicy(string Name, string Algorithm, uint Size, uint KeyType,
            uint Usage, uint Export, string Descriptor);

        private const uint MachineKey = 0x20, SigningUsage = 2;
        private const uint UnsafeInputAttributes = 0x10 | 0x40 | 0x400; // Directory, device, reparse point.

#if (FLEET_HOME_OWNER_PREFLIGHT || FLEET_HOME_OWNER_PROVISIONING) && FLEET_HOME_OWNER_PROVISIONING_TESTS
#error Production owner binding and inert provisioning fixtures must remain separate.
#endif

#if FLEET_HOME_OWNER_PREFLIGHT || FLEET_HOME_OWNER_PROVISIONING
        // Only a fixed, reviewed companion of this type may project the verified original evidence.
        // No key reads, operator impersonation, permit consumption, caller-provided callbacks or
        // authority derived from JS status text. The same original object and withdrawal bind import.
        // Without that companion, the optional partial call is erased and the observation is null.
        static partial void ReadVerifiedPreflight(Scope scope, ref Attestation verified);
        static partial void ReadApprovedAccessDescriptor(Attestation verified, ref byte[] descriptor);

        private static Attestation ObservePreflight(Scope scope)
        {
            Attestation verified = null;
            ReadVerifiedPreflight(scope, ref verified);
            return verified;
        }
#endif

#if FLEET_HOME_OWNER_PROVISIONING
        // These effect bindings belong to the approved owner compartment.
        // The preflight-only build does not depend on them.
        private static partial ImportApproval ObserveImportApproval(Scope scope);
        private static partial Reservation ConsumeImportDecision(ImportApproval approval, Func<bool> finalGuard);
        private static partial Reservation ReadImportDecision(ImportApproval approval);

        // The fixed owner endpoint opens and retains one local regular file handle exclusively.
        // Transfer ownership of the handle (never a path) only after verifying its original local
        // origin, source identity, owner-only access, reservation and no writable aliases or mappings.
        // The adapter verifies same-handle facts, descriptor, length and withdrawal before reading.
        private sealed record OwnerInput(Reservation Original, SafeFileHandle Handle, InputFile File,
            string AccessDescriptor, bool Exclusive, CancellationToken Withdrawal);
        private static partial OwnerInput TakeVerifiedOwnerInput(Reservation reservation);

        // Only independent provider/policy observation and the existing durable
        // authority can supply these records. A successful import is not a receipt.
        private static partial PersistedKey ObservePersistedKey(Reservation reservation);
        private static partial Retained RetainCustody(PersistedKey key, Func<bool> finalGuard);
        private static partial Retained ReadCustody(Reservation reservation);
#endif

        internal static string CheckReadiness(Scope scope)
        {
#if FLEET_HOME_OWNER_PREFLIGHT || FLEET_HOME_OWNER_PROVISIONING
            if (!OperatingSystem.IsWindows()) return Held;
            try
            {
                if (!ValidScope(scope) || !IsOwner(scope, CurrentOwner())) return Held;
                var proof = ObservePreflight(scope);
                if (proof == null) return Held;
                var service = ResolveService(scope);
                if (!ReadyAt(scope, proof, CurrentOwner(), service, Now()) ||
                    ApprovedAccessDescriptor(scope, proof) == null || !ProviderReportsDescriptorSupport()) return Held;
                var latest = ResolveService(scope);
                return latest == service && ReadyAt(scope, proof, CurrentOwner(), latest, Now()) ? Ready : Held;
            }
            catch { return Held; }
#else
            return Held;
#endif
        }

        // A protected owner command may call this only after separate, current
        // import approval. No private input is provided by its callers.
        internal static Handoff Provision(Scope scope, CancellationToken stop)
        {
#if FLEET_HOME_OWNER_PROVISIONING
            if (!OperatingSystem.IsWindows() || !stop.CanBeCanceled) return null;
            char[] pem = null;
            byte[] pkcs1 = null, pkcs8 = null;
            try
            {
                Require(ValidScope(scope) && IsOwner(scope, CurrentOwner()));
                var ready = ObservePreflight(scope);
                Require(ready != null);
                var service = ResolveService(scope);
                Require(ReadyAt(scope, ready, CurrentOwner(), service, Now()));
                var accessDescriptor = ApprovedAccessDescriptor(scope, ready);
                Require(accessDescriptor != null && ProviderReportsDescriptorSupport());
                var approval = ObserveImportApproval(scope);
                Reservation retained = null;
                long last = 0;
                int closed = 0;
                void Close() => Interlocked.Exchange(ref closed, 1);
                bool Current()
                {
                    if (Volatile.Read(ref closed) != 0) return false;
                    try
                    {
                        var latestReady = ObservePreflight(scope);
                        var latestApproval = ObserveImportApproval(scope);
                        bool original = ReferenceEquals(latestReady, ready) && ReferenceEquals(latestApproval, approval);
                        if (retained != null) original &= ReadImportDecision(approval) == retained;
                        var currentService = ResolveService(scope);
                        var caller = CurrentOwner();
                        long now = Now();
                        Require(original && currentService == service && Volatile.Read(ref closed) == 0 &&
                            !stop.IsCancellationRequested && now >= last &&
                            ImportAt(scope, ready, approval, caller, currentService, now));
                        last = now;
                        return true;
                    }
                    catch { Close(); return false; }
                }

                Require(Current());
                var reservation = Once(Current, Close, guard => ConsumeImportDecision(approval, guard));
                Require(ReservationMatches(reservation, approval));
                retained = reservation;
                Require(Current());

                pem = new char[PemLimit];
                int count = Once(Current, Close, guard => ReadOwnerPem(reservation, pem, Current, guard));
                Require(count > 0 && count <= pem.Length);
                pkcs1 = new byte[PemLimit];
                Require(DecodePkcs1(pem.AsSpan(0, count), pkcs1, out int decoded));

                using (var rsa = new RSACng())
                {
                    rsa.ImportRSAPrivateKey(pkcs1.AsSpan(0, decoded), out int used);
                    Require(used == decoded && rsa.KeySize >= 2048 && rsa.KeySize <= 8192 &&
                        PublicFingerprint(rsa) == approval.AppFingerprint && Current());
                    pkcs8 = rsa.ExportPkcs8PrivateKey();
                }
                CryptographicOperations.ZeroMemory(pkcs1);
                Array.Clear(pem, 0, pem.Length);
                string uniqueName = Once(Current, Close,
                    guard => PersistNamedMachineKey(scope, pkcs8, accessDescriptor, Current, guard));
                Require(!String.IsNullOrEmpty(uniqueName));
                CryptographicOperations.ZeroMemory(pkcs8);

                var observed = ObservePersistedKey(reservation);
                Require(PersistedMatches(scope, approval, reservation, observed) &&
                    observed.UniqueName == uniqueName && Current());
                VerifyOpenedKey(scope, observed);
                Require(Current());

                var receipt = Once(Current, Close, guard => RetainCustody(observed, guard));
                Require(receipt != null && ReadCustody(reservation) == receipt && Current());
                return Project(scope, approval, reservation, observed, receipt);
            }
            catch { return null; }
            finally
            {
                if (pem != null) Array.Clear(pem, 0, pem.Length);
                if (pkcs1 != null) CryptographicOperations.ZeroMemory(pkcs1);
                if (pkcs8 != null) CryptographicOperations.ZeroMemory(pkcs8);
            }
#else
            return null;
#endif
        }

#if FLEET_HOME_OWNER_PREFLIGHT || FLEET_HOME_OWNER_PROVISIONING
        private static long Now() => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        private static OwnerIdentity CurrentOwner()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            return new OwnerIdentity(identity.User?.Value, identity.IsAuthenticated, impersonated != null);
        }

        // Resolve only the approved local NT SERVICE identity. The independent
        // operator evidence separately identifies the process token that passed preflight.
        private static ServiceMapping ResolveService(Scope scope)
        {
            var account = new NTAccount("NT SERVICE", scope.ServiceName);
            var sid = (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
            var reverse = (NTAccount)sid.Translate(typeof(NTAccount));
            return new ServiceMapping(reverse.Value, sid.Value);
        }

        private const string SecurityDescriptor = "Security Descr";
        private const uint OwnerAndDacl = 0x00000005, Silent = 0x00000040;
        private const int DescriptorLimit = 4096;

        private static byte[] ApprovedAccessDescriptor(Scope scope, Attestation proof)
        {
            byte[] approved = null;
            ReadApprovedAccessDescriptor(proof, ref approved);
            if (approved == null || approved.Length > DescriptorLimit) return null;
            var bytes = (byte[])approved.Clone();
            return DescriptorPin(bytes, scope.Owner) == scope.Bindings.AccessPolicy &&
                KeyAccessSeparates(bytes, scope) ? bytes : null;
        }

        // Hash the owner SID and protected DACL fields, excluding provider-specific
        // layout, group and audit fields. The ACL shape and effective access are reviewed
        // independently. An empty, inherited, unprotected or non-original DACL fails closed.
        private static string DescriptorPin(byte[] bytes, string owner, bool ownerOnly = false)
        {
            if (bytes == null || bytes.Length == 0 || bytes.Length > DescriptorLimit) return null;
            var descriptor = new RawSecurityDescriptor(bytes, 0);
            var acl = descriptor.DiscretionaryAcl;
            const ControlFlags required = ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected;
            if ((descriptor.ControlFlags & required) != required || descriptor.Owner?.Value != owner ||
                acl == null || acl.Count == 0 || acl.Cast<GenericAce>().Any(ace => (ace.AceFlags & AceFlags.Inherited) != 0))
                return null;
            if (ownerOnly)
            {
                if (acl.Count != 1 || acl[0] is not CommonAce ace || ace.AceFlags != AceFlags.None ||
                    ace.IsCallback || ace.AceQualifier != AceQualifier.AccessAllowed ||
                    ace.SecurityIdentifier.Value != owner || (ace.AccessMask & 1) == 0) return null;
            }
            int ownerLength = descriptor.Owner.BinaryLength;
            var projected = new byte[sizeof(int) + ownerLength + acl.BinaryLength];
            BinaryPrimitives.WriteInt32LittleEndian(projected, ownerLength);
            descriptor.Owner.GetBinaryForm(projected, sizeof(int));
            acl.GetBinaryForm(projected, sizeof(int) + ownerLength);
            return Convert.ToHexString(SHA256.HashData(projected)).ToLowerInvariant();
        }

        // Effective access under the real operator and worker tokens is still independently
        // attested. Reject broad grants and administrative rights for the operator at the source.
        private static bool KeyAccessSeparates(byte[] bytes, Scope scope)
        {
            // Generic read, synchronize, read control, read data, read EA, read attributes.
            const uint operatorRead = 0x80120089;
            var acl = new RawSecurityDescriptor(bytes, 0).DiscretionaryAcl;
            bool ownerGranted = false, operatorGranted = false;
            foreach (GenericAce entry in acl)
            {
                if (entry is not CommonAce ace || ace.IsCallback || ace.AceFlags != AceFlags.None)
                    return false;
                string principal = ace.SecurityIdentifier.Value;
                if (ace.AceQualifier == AceQualifier.AccessDenied) continue;
                if (ace.AceQualifier != AceQualifier.AccessAllowed) return false;
                if (principal == scope.Owner) ownerGranted |= ace.AccessMask != 0;
                else if (principal == scope.Operator)
                {
                    uint rights = unchecked((uint)ace.AccessMask);
                    if ((rights & ~operatorRead) != 0) return false;
                    operatorGranted |= rights != 0;
                }
                else if (principal != "S-1-5-18") return false; // Windows itself.
            }
            return ownerGranted && operatorGranted;
        }

        private static bool ProviderReportsDescriptorSupport()
        {
            int status = NCryptOpenStorageProvider(out var provider, ProviderName, 0);
            using (provider)
            {
                return status == 0 && provider != null && !provider.IsInvalid &&
                    ReadDword(provider, "Security Descr Support") == 1;
            }
        }

        private static byte[] ReadProperty(SafeHandle handle, string name, uint flags = 0)
        {
            uint options = flags | Silent;
            Require(NCryptGetProperty(handle, name, null, 0, out int size, options) == 0 &&
                size > 0 && size <= DescriptorLimit);
            var data = new byte[size];
            Require(NCryptGetProperty(handle, name, data, data.Length, out int read, options) == 0 && read == size);
            return data;
        }

        private static uint ReadDword(SafeHandle handle, string name)
        {
            var bytes = ReadProperty(handle, name);
            Require(bytes.Length == sizeof(uint));
            return BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        }

        private static string ReadName(SafeNCryptKeyHandle key, string property)
        {
            var data = ReadProperty(key, property);
            Require(data.Length % sizeof(char) == 0 && data.Length >= 2 && data[^1] == 0 && data[^2] == 0);
            string value = Encoding.Unicode.GetString(data, 0, data.Length - sizeof(char));
            Require(value.Length > 0 && value.Length <= 512 && !value.Contains('\0'));
            return value;
        }

        [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int NCryptOpenStorageProvider(out SafeNCryptProviderHandle provider, string name, uint flags);

        [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int NCryptGetProperty(SafeHandle handle, string name, [Out] byte[] output,
            int length, out int used, uint flags);
#endif

#if FLEET_HOME_OWNER_PROVISIONING

        private static int ReadOwnerPem(Reservation reservation, Span<char> destination,
            Func<bool> current, Func<bool> finalGuard)
        {
            var input = TakeVerifiedOwnerInput(reservation);
            if (input == null) return 0;
            using var handle = input.Handle;
            string owner = reservation.Approval.Original.Owner;
            Require(ReferenceEquals(input.Original, reservation) && input.Exclusive &&
                input.Withdrawal == reservation.Approval.Readiness.Withdrawal &&
                input.Withdrawal.CanBeCanceled && !input.Withdrawal.IsCancellationRequested &&
                handle != null && !handle.IsInvalid && !handle.IsClosed && Pin(input.AccessDescriptor));
            Require(InputMatches(input.File, ObserveInputFile(handle), destination.Length) &&
                ReadInputDescriptor(handle, owner) == input.AccessDescriptor);
            var bytes = new byte[checked((int)input.File.Length)];
            try
            {
                Require(finalGuard() && !input.Withdrawal.IsCancellationRequested);
                int done = 0;
                while (done < bytes.Length)
                {
                    Require(!input.Withdrawal.IsCancellationRequested);
                    int count = RandomAccess.Read(handle, bytes.AsSpan(done), done);
                    Require(count > 0);
                    done += count;
                    Require(current());
                }
                Require(InputMatches(input.File, ObserveInputFile(handle), destination.Length) &&
                    ReadInputDescriptor(handle, owner) == input.AccessDescriptor &&
                    current() && !input.Withdrawal.IsCancellationRequested &&
                    CopyPemAscii(bytes, destination));
                return bytes.Length;
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }

        private static InputFile ObserveInputFile(SafeFileHandle handle)
        {
            const uint disk = 1;
            Require(GetFileType(handle) == disk);
            Require(GetFileInformationByHandle(handle, out var facts));
            ulong fileIndex = ((ulong)facts.IndexHigh << 32) | facts.IndexLow;
            long length = checked((long)(((ulong)facts.SizeHigh << 32) | facts.SizeLow));
            return new InputFile(facts.Volume, fileIndex, length, facts.Links, facts.Attributes);
        }

        private static string ReadInputDescriptor(SafeFileHandle handle, string owner)
        {
            const int fileObject = 1;
            uint status = GetSecurityInfo(handle, fileObject, OwnerAndDacl,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out IntPtr descriptor);
            try
            {
                Require(status == 0 && descriptor != IntPtr.Zero);
                uint length = GetSecurityDescriptorLength(descriptor);
                Require(length > 0 && length <= DescriptorLimit);
                var bytes = new byte[(int)length];
                Marshal.Copy(descriptor, bytes, 0, bytes.Length);
                return DescriptorPin(bytes, owner, ownerOnly: true);
            }
            finally
            {
                if (descriptor != IntPtr.Zero) LocalFree(descriptor);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            internal uint Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint GetFileType(SafeFileHandle file);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern uint GetSecurityInfo(SafeFileHandle handle, int type, uint information,
            IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr pointer);

        private const uint DeferFinalization = 0x00000400, PkcsKeyName = 45;
        private const int KeyNotFound = unchecked((int)0x80090016);

        private static string PersistNamedMachineKey(Scope scope, byte[] pkcs8, byte[] accessDescriptor,
            Func<bool> current, Func<bool> finalGuard)
        {
            Require(pkcs8 != null && pkcs8.Length > 0 && pkcs8.Length <= PemLimit && current());
            int status = NCryptOpenStorageProvider(out var provider, ProviderName, 0);
            using (provider)
            {
                Require(status == 0 && provider != null && !provider.IsInvalid &&
                    ReadDword(provider, "Security Descr Support") == 1);
                RequireNamedKeyMissing(provider, scope.KeyName);
                Require(current());
                // Supply the exact name and machine/deferred flags. No overwrite, legacy
                // store, UI or validation-bypass flags are used.
                using var pending = ImportPending(provider, scope.KeyName, pkcs8);
                Require(current());
                SetProperty(pending, "Key Usage", new byte[] { 2, 0, 0, 0 }, 0);
                SetProperty(pending, "Export Policy", new byte[sizeof(uint)], 0);
                SetProperty(pending, SecurityDescriptor, accessDescriptor, OwnerAndDacl);
                var policy = new PendingPolicy(ReadName(pending, "Name"), ReadName(pending, "Algorithm Name"),
                    ReadDword(pending, "Length"), ReadDword(pending, "Key Type"),
                    ReadDword(pending, "Key Usage"), ReadDword(pending, "Export Policy"),
                    DescriptorPin(ReadProperty(pending, SecurityDescriptor, OwnerAndDacl), scope.Owner));
                Require(PendingMatches(scope.KeyName, scope.Bindings.AccessPolicy, policy));
                // If this provider exposes a usable named key before finalization, refuse.
                RequireNamedKeyMissing(provider, scope.KeyName);
                Require(finalGuard());
                Require(NCryptFinalizeKey(pending, Silent) == 0);
                // Any failure here leaves the original reservation for reconciliation.
                return ReadName(pending, "Unique Name");
            }
        }

        private static void RequireNamedKeyMissing(SafeNCryptProviderHandle provider, string name)
        {
            int status = NCryptOpenKey(provider, out var existing, name, 0, MachineKey | Silent);
            using (existing) Require(status == KeyNotFound);
        }

        private static void SetProperty(SafeNCryptKeyHandle key, string name, byte[] value, uint flags) =>
            Require(NCryptSetProperty(key, name, value, value.Length, flags | Silent) == 0);

        private static SafeNCryptKeyHandle ImportPending(SafeNCryptProviderHandle provider, string name, byte[] pkcs8)
        {
            IntPtr namePointer = Marshal.StringToHGlobalUni(name);
            IntPtr parameter = IntPtr.Zero;
            try
            {
                var buffer = new NativeBuffer
                {
                    Size = checked((name.Length + 1) * sizeof(char)), Type = PkcsKeyName, Data = namePointer
                };
                parameter = Marshal.AllocHGlobal(Marshal.SizeOf<NativeBuffer>());
                Marshal.StructureToPtr(buffer, parameter, false);
                var parameters = new BufferList { Version = 0, Count = 1, Buffers = parameter };
                int result = NCryptImportKey(provider, IntPtr.Zero, "PKCS8_PRIVATEKEY", ref parameters,
                    out var key, pkcs8, pkcs8.Length, MachineKey | DeferFinalization | Silent);
                if (result == 0 && key != null && !key.IsInvalid) return key;
                key?.Dispose();
                throw new InvalidOperationException(Held);
            }
            finally
            {
                if (parameter != IntPtr.Zero) Marshal.FreeHGlobal(parameter);
                Marshal.FreeHGlobal(namePointer);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeBuffer
        {
            internal int Size;
            internal uint Type;
            internal IntPtr Data;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BufferList
        {
            internal uint Version, Count;
            internal IntPtr Buffers;
        }

        [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int NCryptImportKey(SafeNCryptProviderHandle provider, IntPtr decryptKey, string blobType,
            ref BufferList parameters, out SafeNCryptKeyHandle key, [In] byte[] data, int length, uint flags);

        [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int NCryptOpenKey(SafeNCryptProviderHandle provider, out SafeNCryptKeyHandle key,
            string name, uint keySpec, uint flags);

        [DllImport("ncrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int NCryptSetProperty(SafeNCryptKeyHandle key, string name, [In] byte[] data,
            int length, uint flags);

        [DllImport("ncrypt.dll", ExactSpelling = true)]
        private static extern int NCryptFinalizeKey(SafeNCryptKeyHandle key, uint flags);

        private static string PublicFingerprint(RSA rsa) =>
            Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();

        private static void VerifyOpenedKey(Scope scope, PersistedKey observed)
        {
            using var key = CngKey.Open(scope.KeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider,
                CngKeyOpenOptions.MachineKey | CngKeyOpenOptions.Silent);
            Require(key.IsMachineKey && key.Algorithm == CngAlgorithm.Rsa && key.KeySize >= 2048 &&
                key.Provider == CngProvider.MicrosoftSoftwareKeyStorageProvider &&
                key.KeyName == scope.KeyName && key.UniqueName == observed.UniqueName &&
                key.KeyUsage == CngKeyUsages.Signing && key.ExportPolicy == CngExportPolicies.None);
            using var handle = key.Handle;
            Require(DescriptorPin(ReadProperty(handle, SecurityDescriptor, OwnerAndDacl), scope.Owner) ==
                scope.Bindings.AccessPolicy);
            using var rsa = new RSACng(key);
            Require(PublicFingerprint(rsa) == observed.Fingerprint);
        }
#endif

        private static bool IsOwner(Scope scope, OwnerIdentity caller) =>
            caller != null && caller.Authenticated && !caller.Impersonating && caller.Sid == scope.Owner;

        private static bool ReadyAt(Scope scope, Attestation proof, OwnerIdentity caller, ServiceMapping service, long now)
        {
            if (!ValidScope(scope) || proof == null || !ReferenceEquals(proof.Original, scope) ||
                !IsOwner(scope, caller) || service == null || service.Sid != scope.Operator ||
                service.Account != @"NT SERVICE\" + scope.ServiceName ||
                !proof.Authenticated || !proof.SignatureVerified || !proof.Independent ||
                !proof.Withdrawal.CanBeCanceled ||
                !Inside(scope.Issued, scope.Expires, now) || !Inside(proof.Issued, proof.Expires, now)) return false;

            var js = proof.Js;
            var windows = proof.Windows;
            var provider = proof.Provider;
            return js != null && ReferenceEquals(js.Original, scope) &&
                js.State == Ready && js.Profile == HomeProfile && js.Principals == scope.Principals &&
                js.Actor == scope.Principals.Operator && js.Installation == scope.Installation &&
                js.KeyVersion == scope.KeyVersion && Inside(js.Issued, js.Expires, now) &&
                windows != null && ReferenceEquals(windows.Original, scope) &&
                windows.Machine == scope.Machine && windows.OwnerSid == scope.Owner &&
                windows.OperatorSid == service.Sid && windows.WorkerSid == scope.Worker &&
                windows.Account == service.Account && windows.Authenticated && !windows.Impersonating &&
                windows.Session == 0 && !windows.Interactive && Inside(windows.Issued, windows.Expires, now) &&
                provider != null && ReferenceEquals(provider.Original, scope) &&
                provider.Machine == scope.Machine && provider.KeyName == scope.KeyName &&
                provider.KeyVersion == scope.KeyVersion && provider.Name == ProviderName &&
                provider.Format == PemFormat && provider.Bindings == scope.Bindings &&
                provider.Controls == ControlsRequired && Inside(provider.Issued, provider.Expires, now) &&
                Pin(js.Receipt) && Pin(windows.Receipt) && Pin(provider.Receipt) &&
                !proof.Withdrawal.IsCancellationRequested;
        }

        // ReadyAt never consumes or depends on consumption. Import requires the separately
        // authenticated original outer permit consumption receipt in every case.
        private static bool ImportAt(Scope scope, Attestation proof, ImportApproval approval,
            OwnerIdentity caller, ServiceMapping service, long now) => ReadyAt(scope, proof, caller, service, now) &&
            approval != null && ReferenceEquals(approval.Original, scope) &&
            ReferenceEquals(approval.Readiness, proof) && Pin(approval.AppFingerprint) &&
            approval.PilotConsumed && approval.PilotPermit == scope.PilotPermit &&
            approval.PilotDecision == scope.Decision && Pin(approval.PilotReceipt) &&
            approval.Authenticated && approval.SignatureVerified && approval.Independent &&
            (scope.PreviousReceipt == null || approval.PredecessorFenced) &&
            Inside(approval.Issued, approval.Expires, now);

        private static bool ReservationMatches(Reservation row, ImportApproval approval) =>
            row != null && ReferenceEquals(row.Approval, approval) && Pin(row.Receipt) &&
            row.Receipt != approval.PilotReceipt && row.Durable && row.Exclusive;

        private static bool PersistedMatches(Scope scope, ImportApproval approval, Reservation reservation,
            PersistedKey key) => ReservationMatches(reservation, approval) && key != null &&
            ReferenceEquals(key.Reservation, reservation) && key.Machine == scope.Machine &&
            key.Name == scope.KeyName && !String.IsNullOrWhiteSpace(key.UniqueName) && key.UniqueName.Length <= 512 &&
            key.Provider == ProviderName && key.Fingerprint == approval.AppFingerprint &&
            key.Controls == ControlsRequired && key.Independent && key.RetainedPolicy;

        private static Handoff Project(Scope scope, ImportApproval approval, Reservation reservation,
            PersistedKey key, Retained retained)
        {
            if (!ValidScope(scope) || approval == null || !ReferenceEquals(approval.Original, scope) ||
                !Pin(approval.AppFingerprint) || !PersistedMatches(scope, approval, reservation, key) ||
                retained == null || !ReferenceEquals(retained.Reservation, reservation) ||
                !ReferenceEquals(retained.Key, key) || !retained.Durable || !retained.Independent ||
                !Pin(retained.Receipt) || retained.Receipt == approval.PilotReceipt ||
                retained.Receipt == reservation.Receipt || retained.Receipt == scope.PreviousReceipt) return null;
            return new Handoff(new OriginalKeyReceipt(retained.Receipt, scope.Binding, scope.Machine,
                scope.Operator, scope.KeyName, scope.KeyVersion, scope.Installation.AppId,
                key.Provider, key.UniqueName, key.Fingerprint), scope.Installation);
        }

        private static bool InputMatches(InputFile original, InputFile observed, int capacity) =>
            original != null && original == observed && original.File != 0 &&
            original.Length > 0 && original.Length <= Math.Min(capacity, PemLimit) &&
            original.Links == 1 && (original.Attributes & UnsafeInputAttributes) == 0;

        private static bool CopyPemAscii(ReadOnlySpan<byte> source, Span<char> destination)
        {
            if (source.Length > destination.Length) return false;
            for (int i = 0; i < source.Length; i++)
            {
                byte c = source[i];
                if ((c < 32 && c != 9 && c != 10 && c != 13) || c > 126) return false;
                destination[i] = (char)c;
            }
            return true;
        }

        private static bool PendingMatches(string name, string descriptor, PendingPolicy policy) =>
            policy != null && policy.Name == name && policy.Algorithm == "RSA" &&
            policy.Size >= 2048 && policy.Size <= 8192 && policy.KeyType == MachineKey &&
            policy.Usage == SigningUsage && policy.Export == 0 && Pin(descriptor) && policy.Descriptor == descriptor;

        // Check the one RFC 7468 envelope before any RSA decoder is called.
        private static bool DecodePkcs1(ReadOnlySpan<char> pem, Span<byte> output, out int written)
        {
            written = 0;
            if (pem.IsEmpty || pem.Length > PemLimit || !PemEncoding.TryFind(pem, out var fields) ||
                !pem[fields.Label].SequenceEqual("RSA PRIVATE KEY".AsSpan()) ||
                fields.DecodedDataLength <= 0 || fields.DecodedDataLength > 8192 || fields.DecodedDataLength > output.Length) return false;
            var (offset, length) = fields.Location.GetOffsetAndLength(pem.Length);
            if (!pem[..offset].Trim().IsEmpty || !pem[(offset + length)..].Trim().IsEmpty) return false;
            return Convert.TryFromBase64Chars(pem[fields.Base64Data], output, out written) &&
                written == fields.DecodedDataLength;
        }

        private static T Once<T>(Func<bool> current, Action close, Func<Func<bool>, T> action)
        {
            var owner = Thread.CurrentThread;
            int state = 0;
            bool Final()
            {
                if (!ReferenceEquals(Thread.CurrentThread, owner) ||
                    Interlocked.CompareExchange(ref state, 1, 0) != 0 || !current() ||
                    Interlocked.CompareExchange(ref state, 2, 1) != 1)
                {
                    Interlocked.Exchange(ref state, -1);
                    close();
                    return false;
                }
                return true;
            }

            T result;
            try { Require(current()); result = action(Final); }
            finally
            {
                if (Interlocked.CompareExchange(ref state, 3, 2) != 2)
                {
                    Interlocked.Exchange(ref state, -1);
                    close();
                }
            }
            Require(Volatile.Read(ref state) == 3 && current());
            return result;
        }

        private static bool ValidScope(Scope scope)
        {
            if (scope == null || scope.Installation == null) return false;
            var app = scope.Installation;
            return new[] { scope.Binding, scope.Decision, scope.Machine, scope.PilotPermit, scope.KeyVersion }
                .All(Pin) && (scope.PreviousReceipt == null || Pin(scope.PreviousReceipt)) &&
                scope.Principals != null &&
                DistinctPins(scope.Principals.Owner, scope.Principals.Operator, scope.Principals.Worker) &&
                scope.Bindings != null && new[] { scope.Bindings.Ingress, scope.Bindings.Importer,
                    scope.Bindings.Persistence, scope.Bindings.AccessPolicy, scope.Bindings.Platform }.All(Pin) &&
                !String.IsNullOrWhiteSpace(scope.ServiceName) && scope.ServiceName.Length <= 256 &&
                scope.ServiceName.Trim() == scope.ServiceName &&
                !scope.ServiceName.Any(c => c == '/' || c == '\\' || Char.IsControl(c)) &&
                ValidSid(scope.Owner) && VirtualServiceSid(scope.Operator) && ValidSid(scope.Worker) &&
                scope.Owner != scope.Operator && scope.Owner != scope.Worker && scope.Operator != scope.Worker &&
                scope.KeyName != null && Regex.IsMatch(scope.KeyName, @"\A[A-Za-z0-9._-]{1,160}\z") &&
                app.Audience == "https://api.github.com" && Positive(app.AppId) && Positive(app.InstallationId) &&
                Positive(app.RepositoryNumber) && app.RepositoryId != null &&
                Regex.IsMatch(app.RepositoryId, @"\A[A-Za-z0-9_+-]{8,240}={0,2}\z") && Pin(app.Incarnation);
        }

        private static bool DistinctPins(params string[] pins) =>
            pins.All(Pin) && pins.Distinct(StringComparer.Ordinal).Count() == pins.Length;

        private static bool VirtualServiceSid(string sid) => sid != null &&
            Regex.IsMatch(sid, @"\AS-1-5-80(?:-(?:0|[1-9][0-9]{0,9})){5}\z") &&
            sid.Split('-').Skip(4).All(part => UInt32.TryParse(part, out _));

        private static bool ValidSid(string sid) => sid != null && sid.Length <= 184 &&
            Regex.IsMatch(sid, @"\AS-1(?:-(?:0|[1-9][0-9]{0,14})){2,16}\z");
        private static bool Inside(long issued, long expires, long now) => issued > 0 && issued <= now && now < expires;
        private static bool Positive(long n) => n > 0 && n <= 9_007_199_254_740_991L;
        private static bool Pin(string value) => value != null && value.Length == 64 &&
            value.Any(c => c != '0') && value.All(c => "0123456789abcdef".Contains(c));
        private static void Require(bool ok) { if (!ok) throw new InvalidOperationException(Held); }

#if FLEET_HOME_OWNER_PROVISIONING_TESTS
        internal static bool ReadyForTests(Scope scope, Attestation proof, OwnerIdentity caller,
            ServiceMapping service, long now) => ReadyAt(scope, proof, caller, service, now);
        internal static bool ImportForTests(Scope scope, Attestation proof, ImportApproval approval, OwnerIdentity caller,
            ServiceMapping service, long now) => ImportAt(scope, proof, approval, caller, service, now);
        internal static bool InputForTests(InputFile original, InputFile observed, int capacity) =>
            InputMatches(original, observed, capacity);
        internal static bool PendingForTests(string name, string descriptor, PendingPolicy policy) =>
            PendingMatches(name, descriptor, policy);
        internal static bool CopyAsciiForTests(ReadOnlySpan<byte> source, Span<char> destination) =>
            CopyPemAscii(source, destination);
        internal static bool DecodeForTests(ReadOnlySpan<char> pem, Span<byte> output, out int written) =>
            DecodePkcs1(pem, output, out written);
        internal static Handoff ProjectForTests(Scope scope, ImportApproval approval, Reservation reservation,
            PersistedKey key, Retained retained) => Project(scope, approval, reservation, key, retained);
        internal static bool GuardForTests(Func<Func<bool>, bool> action)
        {
            bool active = true;
            try { return Once(() => active, () => active = false, action); }
            catch (InvalidOperationException failure) when (failure.Message == Held) { return false; }
        }
#endif
    }
}
