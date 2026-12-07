# from openai import OpenAI

# client = OpenAI(
#     base_url="http://localhost:11434/v1",
#     api_key="ollama",  # Required by the SDK, ignored by local Ollama
# )

# response = client.chat.completions.create(
#     model="gemma3:1b",
#     messages=[
#         {"role": "system", "content": "You are a helpful coding assistant."},
#         {"role": "user", "content": "Write a Python function to check a leap year."},
#     ],
#     temperature=0.5,
# )

# print(response.choices[0].message.content)
# from openai import OpenAI

# client = OpenAI(base_url="http://localhost:11434/v1", api_key="ollama")

# stream = client.chat.completions.create(
#     model="gemma3:1b",
#     messages=[{"role": "user", "content": "Explain how leap years work in 3 bullet points."}],
#     stream=True,
# )

# for chunk in stream:
#     delta = chunk.choices[0].delta
#     if delta.content is not None:
#         print(delta.content, end="", flush=True)
# print()[cite: 6]from openai import OpenAI

# client = OpenAI(base_url="http://localhost:11434/v1", api_key="ollama")
# messages = [{"role": "system", "content": "You are a helpful assistant."}]

# while True:
#     user_input = input("\nYou: ")
#     if user_input.lower() in ["exit", "quit", "/bye"]:
#         break

#     messages.append({"role": "user", "content": user_input})
#     response = client.chat.completions.create(model="gemma3:1b", messages=messages)
#     reply = response.choices[0].message.content

#     print(f"\nAI: {reply}")
#     messages.append({"role": "assistant", "content": reply})[cite: 6, 7]
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:11434/v1",
    api_key="ollama",
)

response = client.chat.completions.create(
    model="gemma3:1b",
    messages=[
        {"role": "system", "content": "You are a helpful coding assistant."},
        {"role": "user", "content": "Write a Python function to check a leap year."},
    ],
    temperature=0.5,
)

print(response.choices[0].message.content)