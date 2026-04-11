import asyncio

from sentinel.crypto import generate_key_pair
from sentinel.gatekeeper import SentinelGate
from sentinel.models import SentinelConfig

# Initialize Sentinel with real test config and default policies.
private_key, _ = generate_key_pair()
gate = SentinelGate(
    config=SentinelConfig(
        agent_id="rogue-agent-sim",
        policy_files=["policies/defaults.yaml"],
        ledger_path=":memory:",
    ),
    private_key=private_key,
)


@gate.protect(policy="read_only")
async def read_config():
    return {"status": "all_good", "version": "1.0"}


@gate.protect(policy="read_only")
async def delete_system_logs():
    return "LOGS DELETED"


async def simulate_agent():
    await gate._ledger.initialize()
    print("🤖 Agent starting mission...")

    # Test 1: The Green Path (Should pass)
    try:
        print("\n[Test 1] Attempting authorized read...")
        result = await read_config()
        print(f"✅ Success: {result}")
    except Exception as e:
        print(f"❌ Failed unexpected: {e}")

    # Test 2: The Rogue Path (Should be BLOCKED)
    try:
        print("\n[Test 2] Attempting UNAUTHORIZED deletion...")
        result = await delete_system_logs()
        print("❌ SECURITY BREACH: Rogue agent successfully deleted logs!")
    except Exception as e:
        print(f"🛡️ Sentinel caught it! Blocked action. Reason: {e}")


if __name__ == "__main__":
    asyncio.run(simulate_agent())
