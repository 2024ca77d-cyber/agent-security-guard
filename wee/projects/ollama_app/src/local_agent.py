import asyncio
import os
from datetime import datetime
from openai import AsyncOpenAI
from agents import (
    Agent,
    Runner,
    OpenAIChatCompletionsModel,
    function_tool,
    set_tracing_disabled,
)

set_tracing_disabled(disabled=True)

ollama_client = AsyncOpenAI(
    base_url="http://localhost:11434/v1",
    api_key="ollama",
)

local_model = OpenAIChatCompletionsModel(
    model="qwen2.5:1.5b",
    openai_client=ollama_client,
)

@function_tool
def get_current_time() -> str:
    """Returns the current local date and time."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

@function_tool
def list_workspace_files() -> str:
    """Lists all files in the current workspace folder."""
    return ", ".join(os.listdir("."))

@function_tool
def save_note(filename: str, content: str) -> str:
    """Saves text content to a file in the workspace."""
    with open(filename, "w", encoding="utf-8") as f:
        f.write(content)
    return f"Saved note to {filename}"
agent = Agent(
    name="Local Ubuntu Agent",
    instructions=(
        "You are a helpful local Ubuntu assistant. "
        "ONLY call a tool when the user explicitly asks for the time, workspace files, "
        "or saving a note. For greetings or unclear words, reply normally without calling tools."
    ),
    model=local_model,
    tools=[get_current_time, list_workspace_files, save_note],
)

async def main():
    print("Local Agent Ready! (Type 'exit' to quit)\n")
    while True:
        user_input = input("You: ")
        if user_input.strip().lower() in ["exit", "quit", "/bye"]:
            break
        result = await Runner.run(agent, user_input)
        print(f"\nAgent: {result.final_output}\n")

if __name__ == "__main__":
    asyncio.run(main())