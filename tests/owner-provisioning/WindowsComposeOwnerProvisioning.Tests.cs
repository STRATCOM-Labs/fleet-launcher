#if FLEET_HOME_OWNER_PROVISIONING_TESTS
using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Owner = Fleet.Operator.WindowsComposeOwnerProvisioning;
using Installation = Fleet.Operator.WindowsComposeInstallation.Installation;

namespace Fleet.Operator
{
    // Inert format markers and synthetic evidence only. No private key fixture.
    internal static class WindowsComposeOwnerProvisioningTests
    {
        private const long Now = 1_800_000_000;
        private static string Pin(char digit) => new string(digit, 64);

        private static void Check(bool accepted)
        {
            if (!accepted) throw new InvalidOperationException("synthetic assertion");
        }

        internal static void Run()
        {
            var installation = new Installation("https://api.github.com", 31, 37, "Repository_41", 41, Pin('a'));
            var scope = new Owner.Scope(Pin('b'), Pin('c'), Pin('d'), Pin('e'),
                "S-1-5-21-1-2-3-1001", "S-1-5-80-1-2-3-4-5", "S-1-5-21-1-2-3-1002",
                "fixture-key", Pin('f'), null, installation, Now - 10, Now + 30,
                "fixture-service", new Owner.PrincipalPins(Pin('1'), Pin('2'), Pin('3')),
                new Owner.ProviderBindings(Pin('4'), Pin('5'), Pin('6'), Pin('7'), Pin('8')));
            using var withdrawal = new CancellationTokenSource();
            var owner = new Owner.OwnerIdentity(scope.Owner, true, false);
            var service = new Owner.ServiceMapping(@"NT SERVICE\" + scope.ServiceName, scope.Operator);
            var js = new Owner.JsReadiness(scope, Pin('8'), "ready-for-owner-review", Owner.HomeProfile,
                scope.Principals, scope.Principals.Operator, scope.Installation, scope.KeyVersion,
                Now - 2, Now + 11);
            var windows = new Owner.WindowsOperatorEvidence(scope, Pin('9'), scope.Machine,
                scope.Owner, scope.Operator, scope.Worker, service.Account, 0,
                true, false, false, Now - 3, Now + 12);
            var provider = new Owner.ProviderEvidence(scope, Pin('a'), scope.Machine, scope.KeyName,
                scope.KeyVersion, Owner.ProviderName, Owner.PemFormat, scope.Bindings, Owner.ControlsRequired,
                Now - 2, Now + 11);
            var ready = new Owner.Attestation(scope, js, windows, provider, true, true, true,
                Now - 1, Now + 10, withdrawal.Token);
            var approval = new Owner.ImportApproval(ready, scope, Pin('1'), scope.PilotPermit, scope.Decision,
                Pin('2'), true, true, true, true, true, Now - 1, Now + 9);
            var reservation = new Owner.Reservation(approval, Pin('3'), true, true);
            var stored = new Owner.PersistedKey(reservation, scope.Machine, scope.KeyName, "fixture-unique",
                Owner.ProviderName, approval.AppFingerprint, Owner.ControlsRequired, true, true);
            var retained = new Owner.Retained(reservation, stored, Pin('4'), true, true);

            CheckDefaultHold(scope, withdrawal.Token);
            CheckReadiness(scope, ready, owner, service);
            CheckFormat();
            CheckOwnerInput();
            CheckPendingPolicy();
            CheckImport(scope, ready, approval, owner, service);
            CheckHandoff(scope, approval, reservation, stored, retained);
            CheckGuard();

            withdrawal.Cancel();
            Check(!Owner.ReadyForTests(scope, ready, owner, service, Now));
            Check(!Owner.ImportForTests(scope, ready, approval, owner, service, Now));
        }

        private static void CheckDefaultHold(Owner.Scope scope, CancellationToken stop)
        {
            Check(Owner.CheckReadiness(scope) == "held");
            Check(Owner.Provision(scope, stop) == null);
        }

        private static void CheckReadiness(Owner.Scope scope, Owner.Attestation ready, Owner.OwnerIdentity owner,
            Owner.ServiceMapping service)
        {
            var js = ready.Js;
            var windows = ready.Windows;
            var provider = ready.Provider;
            Check(Owner.ReadyForTests(scope, ready, owner, service, Now));
            Check(Owner.ReadyForTests(scope, ready, owner, service, Now + 9));
            foreach (var bad in new[] {
                ready with { Original = scope with { } }, ready with { Js = null },
                ready with { Windows = null }, ready with { Provider = null },
                ready with { Authenticated = false }, ready with { Independent = false },
                ready with { SignatureVerified = false }, ready with { Expires = Now },
                ready with { Issued = Now + 1 }, ready with { Withdrawal = CancellationToken.None },
                ready with { Js = js with { Receipt = null } },
                ready with { Js = js with { State = "held" } },
                ready with { Js = js with { Profile = "claude-enterprise" } },
                ready with { Js = js with { Actor = scope.Principals.Owner } },
                ready with { Js = js with { Principals = js.Principals with { Worker = Pin('d') } } },
                ready with { Js = js with { Original = scope with { } } },
                ready with { Js = js with { Installation = scope.Installation with { AppId = 32 } } },
                ready with { Js = js with { Installation = scope.Installation with { InstallationId = 38 } } },
                ready with { Js = js with { Installation = scope.Installation with { RepositoryNumber = 42 } } },
                ready with { Js = js with { Installation = scope.Installation with { RepositoryId = "Repository_42" } } },
                ready with { Js = js with { Installation = scope.Installation with { Incarnation = Pin('d') } } },
                ready with { Js = js with { Installation = scope.Installation with { Audience = "other" } } },
                ready with { Js = js with { KeyVersion = Pin('d') } },
                ready with { Js = js with { Issued = Now + 1 } }, ready with { Js = js with { Expires = Now } },
                ready with { Windows = windows with { Receipt = null } },
                ready with { Windows = windows with { Account = @"NT SERVICE\different" } },
                ready with { Windows = windows with { Machine = Pin('d') } },
                ready with { Windows = windows with { WorkerSid = windows.OwnerSid } },
                ready with { Windows = windows with { OperatorSid = scope.Worker } },
                ready with { Windows = windows with { Authenticated = false } },
                ready with { Windows = windows with { Impersonating = true } },
                ready with { Windows = windows with { Interactive = true } },
                ready with { Windows = windows with { Session = 1 } },
                ready with { Windows = windows with { Issued = Now + 1 } },
                ready with { Windows = windows with { Expires = Now } },
                ready with { Provider = provider with { Receipt = null } },
                ready with { Provider = provider with { Name = "other" } },
                ready with { Provider = provider with { Format = "unsupported" } },
                ready with { Provider = provider with { Machine = Pin('c') } },
                ready with { Provider = provider with { KeyName = "another-key" } },
                ready with { Provider = provider with { KeyVersion = Pin('c') } },
                ready with { Provider = provider with { Bindings = null } },
                ready with { Provider = provider with { Bindings = provider.Bindings with { Ingress = Pin('d') } } },
                ready with { Provider = provider with { Bindings = provider.Bindings with { Importer = Pin('d') } } },
                ready with { Provider = provider with { Bindings = provider.Bindings with { Persistence = Pin('d') } } },
                ready with { Provider = provider with { Bindings = provider.Bindings with { AccessPolicy = Pin('d') } } },
                ready with { Provider = provider with { Bindings = provider.Bindings with { Platform = Pin('d') } } },
                ready with { Provider = provider with { Issued = Now + 1 } },
                ready with { Provider = provider with { Expires = Now } } })
                Check(!Owner.ReadyForTests(scope, bad, owner, service, Now));
            foreach (Owner.Controls control in Enum.GetValues<Owner.Controls>())
            {
                var incomplete = ready with { Provider = provider with { Controls = provider.Controls & ~control } };
                Check(!Owner.ReadyForTests(scope, incomplete, owner, service, Now));
            }
            Check(!Owner.ReadyForTests(scope, ready, owner with { Impersonating = true }, service, Now));
            Check(!Owner.ReadyForTests(scope, ready, owner with { Sid = scope.Worker }, service, Now));
            Check(!Owner.ReadyForTests(scope, ready, owner, null, Now));
            Check(!Owner.ReadyForTests(scope, ready, owner, service with { Sid = scope.Worker }, Now));
            Check(!Owner.ReadyForTests(scope, ready, owner, service with { Account = @"NT SERVICE\different" }, Now));

            var generalSid = scope with { Operator = "S-1-5-21-1-2-3-1003" };
            var generalReady = RebindTestEvidence(ready, generalSid);
            Check(!Owner.ReadyForTests(generalSid, generalReady, owner, service with { Sid = generalSid.Operator }, Now));
            var invalidServiceSid = scope with { Operator = "S-1-5-80-4294967296-2-3-4-5" };
            Check(!Owner.ReadyForTests(invalidServiceSid, RebindTestEvidence(ready, invalidServiceSid), owner,
                service with { Sid = invalidServiceSid.Operator }, Now));
        }

        private static Owner.Attestation RebindTestEvidence(Owner.Attestation proof, Owner.Scope scope) => proof with
        {
            Original = scope,
            Js = proof.Js with { Original = scope },
            Windows = proof.Windows with { Original = scope, OperatorSid = scope.Operator },
            Provider = proof.Provider with { Original = scope }
        };

        private static void CheckFormat()
        {
            // AQID is a three-byte dummy marker and is not an RSA key.
            const string pkcs1 = "-----BEGIN RSA PRIVATE KEY-----\nAQID\n-----END RSA PRIVATE KEY-----";
            var dest = new byte[16];
            Check(Owner.DecodeForTests(pkcs1, dest, out int count) && count == 3 &&
                dest.Take(count).SequenceEqual(new byte[] { 1, 2, 3 }));
            foreach (var bad in new[] { "", pkcs1 + "\n" + pkcs1, "prefix" + pkcs1,
                pkcs1.Replace("RSA PRIVATE KEY", "PRIVATE KEY"),
                pkcs1.Replace("RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"),
                pkcs1.Replace("AQID", "not-base64"),
                pkcs1.Replace("-----END RSA PRIVATE KEY-----", "-----END PUBLIC KEY-----") })
                Check(!Owner.DecodeForTests(bad, dest, out _));
            Check(!Owner.DecodeForTests(pkcs1, new byte[2], out _));
        }

        private static void CheckOwnerInput()
        {
            var original = new Owner.InputFile(7, 9, 3, 1, 0);
            Check(Owner.InputForTests(original, original, 16));
            Check(!Owner.InputForTests(original, original with { File = 10 }, 16));
            Check(!Owner.InputForTests(original, original with { Volume = 8 }, 16));
            Check(!Owner.InputForTests(original, original with { Length = 4 }, 16));
            Check(!Owner.InputForTests(original, original with { Links = 2 }, 16));
            Check(!Owner.InputForTests(original with { Links = 2 }, original with { Links = 2 }, 16));
            foreach (uint flag in new uint[] { 0x10, 0x40, 0x400 })
            {
                var unsuitable = original with { Attributes = flag };
                Check(!Owner.InputForTests(unsuitable, unsuitable, 16));
            }
            Check(!Owner.InputForTests(original, original, 2));
            Check(!Owner.InputForTests(original with { Length = 0 }, original with { Length = 0 }, 16));
            var chars = new char[4];
            Check(Owner.CopyAsciiForTests(new byte[] { 65, 13, 10 }, chars) && chars[0] == 'A');
            Check(!Owner.CopyAsciiForTests(new byte[] { 65, 0, 10 }, chars));
            Check(!Owner.CopyAsciiForTests(new byte[] { 65, 255, 10 }, chars));
        }

        private static void CheckPendingPolicy()
        {
            var pending = new Owner.PendingPolicy("fixture-key", "RSA", 2048, 0x20, 2, 0, Pin('6'));
            Check(Owner.PendingForTests("fixture-key", Pin('6'), pending));
            foreach (var bad in new[] {
                pending with { Name = "replacement-key" }, pending with { Algorithm = "ECDSA" },
                pending with { Size = 1024 }, pending with { Size = 8193 },
                pending with { KeyType = 0 }, pending with { Usage = 3 },
                pending with { Export = 1 }, pending with { Descriptor = Pin('d') } })
                Check(!Owner.PendingForTests("fixture-key", Pin('6'), bad));
        }

        private static void CheckImport(Owner.Scope scope, Owner.Attestation ready, Owner.ImportApproval approval,
            Owner.OwnerIdentity owner, Owner.ServiceMapping service)
        {
            Check(Owner.ImportForTests(scope, ready, approval, owner, service, Now));
            foreach (var bad in new[] { approval with { Original = scope with { } },
                approval with { Readiness = ready with { } }, approval with { PilotConsumed = false },
                approval with { PilotPermit = Pin('7') }, approval with { PilotDecision = Pin('7') },
                approval with { AppFingerprint = "unverified" }, approval with { Expires = Now },
                approval with { Independent = false }, approval with { Authenticated = false },
                approval with { SignatureVerified = false } })
                Check(!Owner.ImportForTests(scope, ready, bad, owner, service, Now));

            var next = scope with { PreviousReceipt = Pin('7') };
            var nextReady = RebindTestEvidence(ready, next);
            var nextApproval = approval with { Original = next, Readiness = nextReady, PredecessorFenced = false };
            Check(!Owner.ImportForTests(next, nextReady, nextApproval, owner, service, Now));
            Check(Owner.ImportForTests(next, nextReady, nextApproval with { PredecessorFenced = true }, owner, service, Now));
        }

        private static void CheckHandoff(Owner.Scope scope, Owner.ImportApproval approval,
            Owner.Reservation reservation, Owner.PersistedKey stored, Owner.Retained retained)
        {
            var handoff = Owner.ProjectForTests(scope, approval, reservation, stored, retained);
            Check(handoff != null && handoff.Installation == scope.Installation &&
                handoff.Key.Receipt == retained.Receipt && handoff.Key.Fingerprint == approval.AppFingerprint &&
                handoff.Key.AppId == scope.Installation.AppId && handoff.Key.Principal == scope.Operator &&
                handoff.Key.KeyVersion == scope.KeyVersion);
            Check(Owner.ProjectForTests(scope, approval, reservation, stored,
                retained with { Reservation = reservation with { } }) == null);
            Check(Owner.ProjectForTests(scope with { Installation = scope.Installation with { InstallationId = 99 } },
                approval, reservation, stored, retained) == null);
            Check(Owner.ProjectForTests(scope, approval, reservation, stored,
                retained with { Receipt = approval.PilotReceipt }) == null);
            foreach (var bad in new[] {
                stored with { Fingerprint = Pin('7') }, stored with { Machine = Pin('7') },
                stored with { Provider = "other" }, stored with { RetainedPolicy = false },
                stored with { Controls = stored.Controls & ~Owner.Controls.OperatorSignOnly } })
                Check(Owner.ProjectForTests(scope, approval, reservation, bad, retained with { Key = bad }) == null);
        }

        private static void CheckGuard()
        {
            Func<bool> late = null;
            bool? foreign = null;
            Check(!Owner.GuardForTests(g => { late = g; return true; }));
            Check(late != null && !late());
            Check(!Owner.GuardForTests(g => {
                foreign = Task.Factory.StartNew(g, CancellationToken.None, TaskCreationOptions.LongRunning,
                    TaskScheduler.Default).GetAwaiter().GetResult();
                return true;
            }));
            Check(foreign == false);
            Check(!Owner.GuardForTests(g => g() && g()));
            Check(Owner.GuardForTests(g => g()));
        }
    }
}
#endif
