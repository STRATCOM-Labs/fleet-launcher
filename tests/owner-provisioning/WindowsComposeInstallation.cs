// Optional host-only signing source. The existing JS operator owns installation
// exchange, the durable decision store and the protected outbound consumer.
using System;
using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;

namespace Fleet.Operator
{
    internal static partial class WindowsComposeInstallation
    {
        private const long MaxSafeInteger = 9_007_199_254_740_991;

        internal sealed record Installation(string Audience, long AppId, long InstallationId,
            string RepositoryId, long RepositoryNumber, string Incarnation);

        // Time bounds are Unix seconds. The authenticated operator supplies the
        // original approved Plan object and verifies the outer permit separately.
        internal sealed record Plan(string Binding, string Decision, string SigningSlot,
            string PilotPermit, string ServiceName, string Principal, string Worker, string Owner,
            string KeyName, string KeyVersion, string KeyReceipt, long Issued, long Expires,
            Installation Installation)
        {
            internal string Machine { get; init; }
        }

        internal sealed record PilotUse(string Permit, string Decision, string Receipt,
            bool Consumed, long Issued, long Expires);

        internal sealed record Approval(Plan Plan, Custody Original, PilotUse Pilot, long Issued,
            long Expires, bool Authenticated, bool Signed, bool Exclusive)
        {
            internal OriginalKeyReceipt Key { get; init; }
            internal string Transaction { get; init; }
        }

        // Fingerprint is lowercase SHA-256 of DER SubjectPublicKeyInfo. Custody
        // supplies this immutable record only from its authenticated original approval.
        internal sealed record OriginalKeyReceipt(string Receipt, string Binding, string Machine,
            string Principal, string KeyName, string KeyVersion, long AppId, string Provider,
            string UniqueName, string Fingerprint);

        internal sealed record KeyFacts(string KeyName, string UniqueName, string Provider,
            bool MachineKey, string Fingerprint);

        internal sealed record Request(string Binding, string Decision, string SigningSlot,
            string PilotReceipt, Installation Installation, string Transaction);

        internal sealed record Consumption(Request Request, string Receipt, bool Durable, bool Exclusive);

        internal sealed record TransferAcknowledgment(Request Request, string SigningReceipt,
            string TransferReceipt, string Transaction);

        // These are nonsecret original-authority ports. In particular no caller
        // selects an implementation that can receive a key handle or assertion.
        internal sealed record Custody(string KeyReceipt, CancellationToken Withdrawal,
            Func<Approval> Observe, Func<Request, Func<bool>, Consumption> ConsumeSigningSlot,
            Func<Request, Consumption> ReadBack);

#if FLEET_COMPOSE_SIGNING_TESTS
        internal
#else
        private
#endif
        delegate TransferAcknowledgment Transfer(Consumption decision, ReadOnlySpan<byte> assertion);

        // The companion is built only with the reviewed private HOME binding.
        // Both partial methods are required in that build. The source-only
        // edition has no route to a live assertion or signing-slot effect.
#if FLEET_HOME_PROTECTED_SIGNING_BRIDGE && FLEET_COMPOSE_SIGNING_TESTS
#error The production signing bridge and inert signing seam are mutually exclusive.
#endif
#if FLEET_HOME_PROTECTED_SIGNING_BRIDGE
        private static partial bool ConfirmHomeTransaction(Approval original);
        private static partial TransferAcknowledgment ConsumeHomeInstallationAssertion(
            Approval original, Consumption decision, ReadOnlySpan<byte> assertion);

        private sealed class FixedCompanion
        {
            private readonly Fence fence;
            private readonly Plan plan;
            private readonly Approval original;
            private readonly Thread owner = Thread.CurrentThread;
            private int sent;

            internal FixedCompanion(Plan plan, Fence fence)
            {
                this.plan = plan;
                this.fence = fence;
                original = fence.Original;
                Require(ConfirmHomeTransaction(original) && fence.Current());
            }

            internal bool MatchesOriginalKey(CngKey key)
            {
                Require(ReferenceEquals(Thread.CurrentThread, owner) && key != null &&
                    key.IsMachineKey && key.Provider == CngProvider.MicrosoftSoftwareKeyStorageProvider);
                // Public information only. WindowsSigner independently checks
                // the key algorithm, size, usage and nonexportability.
                using var rsa = new RSACng(key);
                string fingerprint = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).ToLowerInvariant();
                return MatchKey(plan, original.Key, new KeyFacts(key.KeyName, key.UniqueName,
                    key.Provider.Provider, key.IsMachineKey, fingerprint));
            }

            internal TransferAcknowledgment Send(Consumption decision, ReadOnlySpan<byte> assertion)
            {
                Require(ReferenceEquals(Thread.CurrentThread, owner) && decision != null &&
                    decision.Durable && decision.Exclusive && Pin(decision.Receipt));
                var request = decision.Request;
                Require(request != null && request.Binding == plan.Binding &&
                    request.Decision == plan.Decision && request.SigningSlot == plan.SigningSlot &&
                    request.PilotReceipt == original.Pilot.Receipt && request.Transaction == original.Transaction &&
                    ReferenceEquals(request.Installation, plan.Installation) && !assertion.IsEmpty &&
                    Interlocked.Exchange(ref sent, 1) == 0);
                Require(ConfirmHomeTransaction(original) && fence.Current());
                // The required private sink consumes synchronously inside the
                // exact operator transaction. It retains neither the span nor
                // a copy and returns only a correlated transfer acknowledgment.
                return ConsumeHomeInstallationAssertion(original, decision, assertion);
            }
        }
#endif

        internal sealed record TokenFacts(string Account, string Sid, bool Authenticated,
            bool Impersonating, int Session, bool Interactive);

        // Sign returns only an acknowledgment. Neither the signer nor its
        // assertion is a caller capability. No key is created or imported here.
        internal static bool Sign(Plan plan, Custody custody, CancellationToken stop)
        {
#if FLEET_HOME_PROTECTED_SIGNING_BRIDGE
            if (!OperatingSystem.IsWindows()) return false;
            try
            {
                Validate(plan, custody, stop);
                var fence = new Fence(plan, custody, stop, CurrentToken,
                    () => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
                Require(fence.Current());
                var companion = new FixedCompanion(plan, fence);
                return SignOnce(plan, custody, fence, (issued, expires, guard, current) =>
                {
                    var principal = new SecurityIdentifier(plan.Principal);
                    var worker = new SecurityIdentifier(plan.Worker);
                    var owner = new SecurityIdentifier(plan.Owner);
                    Require(principal.Value == plan.Principal && worker.Value == plan.Worker &&
                        owner.Value == plan.Owner && current());
                    var signer = new WindowsSigner(principal, worker, owner, plan.KeyName,
                        plan.KeyVersion, plan.Installation.AppId, current,
                        key => current() && companion.MatchesOriginalKey(key) && current());
                    return signer.SignAssertion(plan.KeyVersion, plan.Installation.AppId,
                        issued, expires, guard);
                }, companion.Send);
            }
            catch { return false; }
#else
            return false;
#endif
        }

#if FLEET_COMPOSE_SIGNING_TESTS
        internal static bool SignForTests(Plan plan, Custody custody, CancellationToken stop,
            Func<TokenFacts> token, Func<long> clock,
            Func<long, long, Func<bool>, WindowsSigner.Assertion> signer, Transfer transfer)
        {
            try
            {
                Validate(plan, custody, stop);
                return SignOnce(plan, custody, new Fence(plan, custody, stop, token, clock),
                    (issued, expires, guard, _) => signer(issued, expires, guard), transfer);
            }
            catch { return false; }
        }

        internal static bool MatchKeyForTests(Plan plan, OriginalKeyReceipt receipt, KeyFacts opened) =>
            MatchKey(plan, receipt, opened);
#endif

        private static bool SignOnce(Plan plan, Custody custody, Fence fence,
            Func<long, long, Func<bool>, Func<bool>, WindowsSigner.Assertion> sign, Transfer transfer)
        {
            try
            {
                Require(fence.Current());

                var request = new Request(plan.Binding, plan.Decision, plan.SigningSlot,
                    fence.Original.Pilot.Receipt, plan.Installation, fence.Original.Transaction);
                var use = Guarded(fence, guard => custody.ConsumeSigningSlot(request, guard));
                Require(use != null && ReferenceEquals(use.Request, request) && Pin(use.Receipt) &&
                    use.Durable && use.Exclusive && use.Receipt != request.PilotReceipt);
                fence.Retain(use);
                Require(fence.Current());

                long issued = fence.Last - 30;
                long expires = Math.Min(fence.Limit, checked(fence.Last + 240));
                Require(issued > 0 && fence.Last < expires);
                fence.Narrow(expires);

                using var assertion = Guarded(fence, guard => sign(issued, expires, guard, fence.Current));
                Require(assertion != null && fence.Current());
                TransferAcknowledgment acknowledgment = null;
                assertion.Consume(bytes =>
                {
                    Require(bytes != null && bytes.Length > 0 && bytes.Length <= 8192);
                    // No sink can inspect any assertion before this final check;
                    // there is no callback from within the fixed transfer.
                    Require(fence.Current());
                    acknowledgment = transfer(use, bytes);
                });
                return acknowledgment != null && ReferenceEquals(acknowledgment.Request, request) &&
                    acknowledgment.SigningReceipt == use.Receipt && acknowledgment.Transaction == request.Transaction &&
                    Pin(acknowledgment.TransferReceipt) &&
                    acknowledgment.TransferReceipt != use.Receipt &&
                    acknowledgment.TransferReceipt != request.PilotReceipt && fence.Current();
            }
            catch
            {
                // A consumed or ambiguous decision stays consumed. No retry.
                return false;
            }
        }

        private static T Guarded<T>(Fence fence, Func<Func<bool>, T> effect)
        {
            var guard = new SingleUse(fence);
            T value;
            try { value = effect(guard.Take); }
            finally { guard.Close(); }
            if (!guard.Accepted || !fence.Current())
            {
                if (value is IDisposable resource) resource.Dispose();
                throw new InvalidOperationException("held");
            }
            return value;
        }

        private sealed class SingleUse
        {
            private const int Open = 0, Checking = 1, Passed = 2, Closed = 3, Refused = 4;
            private readonly Fence fence;
            private readonly Thread owner = Thread.CurrentThread;
            private int state;

            internal SingleUse(Fence fence) { this.fence = fence; }
            internal bool Accepted => Volatile.Read(ref state) == Closed;

            private bool Refuse()
            {
                Interlocked.Exchange(ref state, Refused);
                fence.Withdraw();
                return false;
            }

            internal void Close()
            {
                if (Interlocked.CompareExchange(ref state, Closed, Passed) != Passed) Refuse();
            }

            internal bool Take()
            {
                if (!ReferenceEquals(Thread.CurrentThread, owner) ||
                    Interlocked.CompareExchange(ref state, Checking, Open) != Open)
                    return Refuse();
                if (!fence.Current() || Interlocked.CompareExchange(ref state, Passed, Checking) != Checking)
                    return Refuse();
                return true;
            }
        }

        private sealed class Fence
        {
            private readonly Plan plan;
            private readonly Custody custody;
            private readonly CancellationToken stop;
            private readonly Func<TokenFacts> token;
            private readonly Func<long> clock;
            private int checking, held;
            private long last, limit;
            private Approval original;
            private Consumption use;

            internal Fence(Plan plan, Custody custody, CancellationToken stop,
                Func<TokenFacts> token, Func<long> clock)
            {
                this.plan = plan;
                this.custody = custody;
                this.stop = stop;
                this.token = token;
                this.clock = clock;
                limit = plan.Expires;
            }

            internal long Last => last;
            internal long Limit => limit;
            internal Approval Original => original;
            internal void Retain(Consumption value) => use = value;
            internal void Narrow(long expires) => limit = Math.Min(limit, expires);
            internal void Withdraw() => Interlocked.Exchange(ref held, 1);

            internal bool Current()
            {
                if (Interlocked.CompareExchange(ref checking, 1, 0) != 0)
                {
                    Withdraw();
                    return false;
                }
                try
                {
                    Require(Volatile.Read(ref held) == 0 && !stop.IsCancellationRequested &&
                        !custody.Withdrawal.IsCancellationRequested);
                    var observation = custody.Observe();
                    Require(observation != null && (original == null || ReferenceEquals(original, observation)) &&
                        ReferenceEquals(observation.Plan, plan) && ReferenceEquals(observation.Original, custody) &&
                        observation.Authenticated && observation.Signed && observation.Exclusive &&
                        Pin(observation.Transaction) && ValidKeyReceipt(plan, observation.Key));
                    var pilot = observation.Pilot;
                    Require(pilot != null && pilot.Consumed && pilot.Permit == plan.PilotPermit &&
                        pilot.Decision == plan.Decision && Pin(pilot.Receipt) && pilot.Receipt != plan.SigningSlot);
                    if (use != null)
                    {
                        var retained = custody.ReadBack(use.Request);
                        Require(retained == use && ReferenceEquals(retained.Request, use.Request));
                    }
                    var caller = token();
                    long now = clock();
                    Require(caller != null && caller.Authenticated && !caller.Impersonating &&
                        !caller.Interactive && caller.Session == 0 && caller.Sid == plan.Principal &&
                        String.Equals(caller.Account, @"NT SERVICE\" + plan.ServiceName, StringComparison.Ordinal));
                    Require(now >= last && Inside(plan.Issued, plan.Expires, now) &&
                        Inside(observation.Issued, observation.Expires, now) &&
                        Inside(pilot.Issued, pilot.Expires, now) && now < limit &&
                        Volatile.Read(ref held) == 0 && !stop.IsCancellationRequested &&
                        !custody.Withdrawal.IsCancellationRequested);
                    original ??= observation;
                    last = now;
                    Narrow(Math.Min(observation.Expires, pilot.Expires));
                    return true;
                }
                catch
                {
                    Withdraw();
                    return false;
                }
                finally
                {
                    Volatile.Write(ref checking, 0);
                }
            }
        }

        private static TokenFacts CurrentToken()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            using var process = Process.GetCurrentProcess();
            return new TokenFacts(identity.Name, identity.User?.Value, identity.IsAuthenticated,
                impersonated != null, process.SessionId, Environment.UserInteractive);
        }

        private static void Validate(Plan plan, Custody custody, CancellationToken stop)
        {
            Require(plan != null && custody != null && stop.CanBeCanceled && custody.Withdrawal.CanBeCanceled &&
                custody.Observe != null && custody.ConsumeSigningSlot != null && custody.ReadBack != null);
            Require(new[] { plan.Binding, plan.Decision, plan.SigningSlot, plan.PilotPermit }.All(Pin) &&
                new[] { plan.Binding, plan.Decision, plan.SigningSlot, plan.PilotPermit }.Distinct(StringComparer.Ordinal).Count() == 4 &&
                Pin(plan.Machine) && Pin(plan.KeyVersion) && Pin(plan.KeyReceipt) && custody.KeyReceipt == plan.KeyReceipt);
            Require(!String.IsNullOrWhiteSpace(plan.ServiceName) && plan.ServiceName.Length <= 256 &&
                plan.ServiceName.Trim() == plan.ServiceName &&
                !plan.ServiceName.Any(c => c == '/' || c == '\\' || Char.IsControl(c)) &&
                plan.Principal != null && Regex.IsMatch(plan.Principal, @"\AS-1-5-80(?:-(?:0|[1-9][0-9]{0,9})){5}\z") &&
                ValidSid(plan.Worker) && ValidSid(plan.Owner) && plan.Worker != plan.Owner &&
                plan.Worker != plan.Principal && plan.Owner != plan.Principal &&
                !String.IsNullOrWhiteSpace(plan.KeyName) && plan.KeyName.Length <= 256);
            var app = plan.Installation;
            Require(app != null && app.Audience == "https://api.github.com" &&
                Positive(app.AppId) && Positive(app.InstallationId) && Positive(app.RepositoryNumber) &&
                app.RepositoryId != null && Regex.IsMatch(app.RepositoryId, @"\A[A-Za-z0-9_+-]{8,240}={0,2}\z") &&
                Pin(app.Incarnation));
        }

        private static bool ValidKeyReceipt(Plan plan, OriginalKeyReceipt receipt) =>
            receipt != null && receipt.Receipt == plan.KeyReceipt && receipt.Binding == plan.Binding &&
            receipt.Machine == plan.Machine && receipt.Principal == plan.Principal &&
            receipt.KeyName == plan.KeyName && receipt.KeyVersion == plan.KeyVersion &&
            receipt.AppId == plan.Installation.AppId && receipt.Provider == "Microsoft Software Key Storage Provider" &&
            !String.IsNullOrWhiteSpace(receipt.UniqueName) && receipt.UniqueName.Length <= 512 &&
            Pin(receipt.Fingerprint);

        private static bool MatchKey(Plan plan, OriginalKeyReceipt receipt, KeyFacts opened) =>
            ValidKeyReceipt(plan, receipt) && opened != null && opened.MachineKey &&
            opened.KeyName == receipt.KeyName && opened.UniqueName == receipt.UniqueName &&
            opened.Provider == receipt.Provider && opened.Fingerprint == receipt.Fingerprint;

        private static bool ValidSid(string value) =>
            value != null && value.Length <= 184 &&
            Regex.IsMatch(value, @"\AS-1(?:-(?:0|[1-9][0-9]{0,14})){2,16}\z");
        private static bool Inside(long issued, long expires, long now) => issued > 0 && issued <= now && now < expires;
        private static bool Positive(long value) => value > 0 && value <= MaxSafeInteger;
        private static bool Pin(string value) => value != null && value.Length == 64 &&
            value.Any(c => c != '0') && value.All(c => "0123456789abcdef".Contains(c));
        private static void Require(bool ok)
        {
            if (!ok) throw new InvalidOperationException("held");
        }
    }
}
