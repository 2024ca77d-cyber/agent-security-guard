import gradio as gr
from openai import OpenAI

client = OpenAI(base_url="http://localhost:11434/v1", api_key="ollama")

def respond(message, history):
    messages = [{"role": "system", "content": "You are a helpful assistant."}]
    messages.extend(history)
    messages.append({"role": "user", 
    "content": message})

    response = client.chat.completions.create(
        model="gemma3:1b",
        messages=messages,
    )
    return response.choices[0].message.content
gr.ChatInterface(fn=respond, title="Local Ollama Chat").launch()
