import os
from datetime import datetime
import gradio as gr
import yfinance as yf
from ddgs import DDGS
from openai import AsyncOpenAI
from agents import (
    Agent,
    Runner,
    SQLiteSession,
    OpenAIChatCompletionsModel,
    function_tool,
    set_tracing_disabled,
)

set_tracing_disabled(disabled=True)

ollama_client = AsyncOpenAI(
    base_url="http://localhost:11434/v1",
    api_key="ollama",
)

# Swap "qwen2.5:1.5b" to "qwen2.5:3b" after running `ollama pull qwen2.5:3b`
local_model = OpenAIChatCompletionsModel(
    model="qwen2.5:1.5b",
    openai_client=ollama_client,
)

# --- TOOLS ---
@function_tool
def get_stock_price(ticker: str) -> str:
    """Fetches live stock price. Append .NS for Indian NSE stocks (e.g., RELIANCE.NS, TCS.NS)."""
    try:
        stock = yf.Ticker(ticker.upper().strip())
        price = stock.fast_info.get("lastPrice")
        currency = stock.fast_info.get("currency", "")
        if price is None:
            hist = stock.history(period="1d")
            if hist.empty:
                return f"No price data found for '{ticker}'."
            price = hist["Close"].iloc[-1]
        return f"{ticker.upper()}: {round(price, 2)} {currency}".strip()
    except Exception as e:
        return f"Error fetching {ticker}: {e}"

@function_tool
def search_web(query: str) -> str:
    """Searches the web for live news, events, and real-time facts."""
    try:
        results = DDGS().text(query, max_results=4)
        if not results:
            return "No search results found."
        return "\n\n".join(f"Title: {r['title']}\nSnippet: {r['body']}" for r in results)
    except Exception as e:
        return f"Search error: {e}"

@function_tool
def get_current_time() -> str:
    """Returns current local date and time."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

@function_tool
def list_workspace_files() -> str:
    """Lists files in the current workspace."""
    return ", ".join(os.listdir("."))

@function_tool
def save_note(filename: str, content: str) -> str:
    """Saves text content to a .txt or .md note in the workspace."""
    safe_name = os.path.basename(filename)
    if not safe_name.endswith((".txt", ".md")):
        return "Guardrail blocked: Only .txt or .md files are allowed."
    with open(safe_name, "w", encoding="utf-8") as f:
        f.write(content)
    return f"Saved note to {safe_name}"

# --- SPECIALIST AGENTS ---
finance_agent = Agent(
    name="Finance Specialist",
    instructions="You fetch stock prices using `get_stock_price`. Use .NS for Indian NSE tickers.",
    model=local_model,
    tools=[get_stock_price],
)

workspace_agent = Agent(
    name="Workspace Specialist",
    instructions="You manage local files and check the time using your workspace tools.",
    model=local_model,
    tools=[get_current_time, list_workspace_files, save_note],
)

# --- TRIAGE ORCHESTRATOR ---
triage_agent = Agent(
    name="All-Purpose Assistant",
    instructions=(
        "You are a helpful AI assistant. "
        "Hand off stock/market price queries to Finance Specialist. "
        "Hand off local file, note-saving, or current time queries to Workspace Specialist. "
        "Use `search_web` for live news/current events. "
        "Answer general knowledge, math, and coding questions directly."
    ),
    model=local_model,
    tools=[search_web],
    handoffs=[finance_agent, workspace_agent],
)

session = SQLiteSession("local_agent_session", "agent_memory.db")

async def chat_with_agent(message, history):
    result = await Runner.run(triage_agent, message, session=session)
    return result.final_output

gr.ChatInterface(
    fn=chat_with_agent,
    title="Multi-Agent Local AI (Memory + Guardrails + Live Data)",
).launch()