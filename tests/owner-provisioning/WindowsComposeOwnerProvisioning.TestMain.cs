#if FLEET_HOME_OWNER_PROVISIONING_TESTS
#if FLEET_HOME_OWNER_PREFLIGHT || FLEET_HOME_OWNER_PROVISIONING || FLEET_HOME_PROTECTED_SIGNING_BRIDGE || FLEET_COMPOSE_SIGNING_TESTS
#error The isolated owner provisioning test entry point requires FLEET_HOME_OWNER_PROVISIONING_TESTS alone.
#endif

namespace Fleet.Operator
{
    internal static class WindowsComposeOwnerProvisioningTestMain
    {
        private static void Main() => global::Fleet.Operator.WindowsComposeOwnerProvisioningTests.Run();
    }
}
#endif
