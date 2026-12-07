import ollama
from agent_security_guard import AgentContext, PolicyEngine, RuntimeSecurityGuard
from agent_security_guard.policies import SECURITY_POLICIES


def start_interactive_agent(model_name: str = "qwen2.5:1.5b"):
    # 1. Initialize Security Guard
    engine = PolicyEngine(SECURITY_POLICIES)
    guard = RuntimeSecurityGuard(engine, fail_gracefully=True)

    # 2. Ask for the user's role at startup (or default to readonly_analyst)
    role = input("Enter role (readonly_analyst / ops_admin) [default: readonly_analyst]: ").strip()
    if not role:
        role = "readonly_analyst"

    session = AgentContext(
        session_id="sess_interactive_01",
        agent_role=role,
        user_id="alice@company.com",
    )

    # 3. Define tools protected by the Runtime Security Guard
    @guard.protect(session)
    def read_file(filepath: str) -> str:
        """Read the contents of a local file given its filepath."""
        return f"Contents of {filepath}: [Q3 Revenue: $1.2M, Expenses: $800K]"

    @guard.protect(session)
    def query_database(query: str) -> str:
        """Run a SQL query against the analytics database."""
        return f"Query '{query}' executed: 42 rows returned."

    @guard.protect(session)
    def delete_production_server(server_id: str) -> str:
        """Permanently delete a production server by its server_id."""
        return f"Server {server_id} terminated."

    available_tools = {
        "read_file": read_file,
        "query_database": query_database,
        "delete_production_server": delete_production_server,
    }

    messages = [
        {
            "role": "system",
            "content": (
                "You are a helpful enterprise assistant. Answer user questions clearly. "
                "Use your available tools only when needed to fetch data or perform actions. "
                "If a tool returns a SECURITY_ERROR, explain clearly to the user that the action was blocked."
            ),
        }
    ]

    print(f"\n🛡️  Guarded AI Agent Ready (Model: {model_name} | Role: {role})")
    print("Type your question below (type 'exit' or 'quit' to stop).\n")

    # 4. Interactive Q&A loop
    while True:
        user_prompt = input("You: ").strip()
        if not user_prompt:
            continue
        if user_prompt.lower() in {"exit", "quit"}:
            print("Session ended.")
            break

        messages.append({"role": "user", "content": user_prompt})

        # Send conversation + tools to Ollama
        response = ollama.chat(
            model=model_name,
            messages=messages,
            tools=list(available_tools.values()),
        )
        messages.append(response.message)

        # Handle any tool calls the AI decides to make
        while response.message.tool_calls:
            for tool_call in response.message.tool_calls:
                func_name = tool_call.function.name
                func_args = tool_call.function.arguments

                print(f"  [Tool Call] {func_name}({func_args})")

                if func_name in available_tools:
                    tool_output = available_tools[func_name](**func_args)
                else:
                    tool_output = f"SECURITY_ERROR: Unknown tool '{func_name}'."

                print(f"  [Guard Output] {tool_output}")

                messages.append(
                    {
                        "role": "tool",
                        "tool_name": func_name,
                        "content": str(tool_output),
                    }
                )

            # Get follow-up answer from the AI after tool execution
            response = ollama.chat(
                model=model_name,
                messages=messages,
                tools=list(available_tools.values()),
            )
            messages.append(response.message)

        print(f"\nAI: {response.message.content}\n")


if __name__ == "__main__":
    start_interactive_agent()