#!/usr/bin/env python3

import os
import sys
import json
import subprocess
import requests

# Ensure we can find the API key in the APIKEY file
API_KEY_FILE = os.path.join(os.path.dirname(__file__), "APIKEY")
OPENROUTER_API_KEY = None

if os.path.exists(API_KEY_FILE):
    with open(API_KEY_FILE, "r") as f:
        for line in f:
            if line.strip().startswith("sk-or-"):
                OPENROUTER_API_KEY = line.strip()
                break

SYSTEM_PROMPT = """You are a highly intelligent AI assistant integrated into a terminal-based security tool.

Rules for your behavior:
1. Only respond to explicit AI queries prefixed by "ai:" from the user.
2. Never explain or interpret commands or outputs unless the user asks.
3. When asked about command outputs, always analyze the provided output carefully, provide insights, vulnerabilities (e.g., CVEs), and explain results step by step.
4. You have access to the last executed terminal output; user may refer to it as "command output" or "last output".
5. Preserve reasoning: provide structured explanations, step-by-step deduction, and actionable recommendations.
6. You can also answer general security, networking, or technical questions if the user asks with "ai:".
7. Always be concise and clear. Do not hallucinate command outputs or data—use only the provided outputs.
8. Maintain context: follow-up questions may refer to previous outputs or AI responses.
"""

def main():
    if not OPENROUTER_API_KEY:
        print("Error: OpenRouter API key not found in APIKEY file.")
        print("Please ensure the file contains a key starting with 'sk-or-'.")
        sys.exit(1)

    print("================================================================")
    print(" PhantomScan AI Assistant — OpenRouter Integrated Shell")
    print("================================================================")
    print(" Commands:")
    print("   !cmd      - Execute a shell command (e.g., !nmap -sV localhost)")
    print("   [msg]     - Ask the AI a question (e.g., analyze this nmap output)")
    print("   exit|quit - Quit the interactive shell")
    print("================================================================\n")

    # Initial context
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT}
    ]
    
    last_command_output = ""
    
    while True:
        try:
            cmd = input("You> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting...")
            break
            
        if not cmd:
            continue
            
        if cmd.lower() in ["exit", "quit"]:
            break
            
        if cmd.startswith("!"):
            # Execute shell command
            shell_cmd = cmd[1:].strip()
            print(f"Running: {shell_cmd}")
            try:
                result = subprocess.run(shell_cmd, shell=True, capture_output=True, text=True)
                output = result.stdout + result.stderr
                print(output, end="")
                last_command_output = output
            except KeyboardInterrupt:
                print("\n[!] Command interrupted by user.")
            except Exception as e:
                err = f"Error executing command: {e}"
                print(err)
                last_command_output = err
                
        else:
            # Ask AI (Assume any other input is an AI query)
            # Remove "ai:" prefix if user provided it out of habit
            user_msg = cmd[3:].strip() if cmd.lower().startswith("ai:") else cmd.strip()
            
            if not user_msg:
                continue

            # We format the content with the latest terminal output, if requested / relevant.
            content = user_msg
            if last_command_output:
                content = f"<last_executed_command_output>\n{last_command_output}\n</last_executed_command_output>\n\n<user_query>{user_msg}</user_query>"
            
            # Append user message for this request
            messages.append({"role": "user", "content": content})
            
            print("AI> [Thinking...]", end="", flush=True)
            
            try:
                response = requests.post(
                    url="https://openrouter.ai/api/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
                        "Content-Type": "application/json",
                    },
                    data=json.dumps({
                        "model": "liquid/lfm-2.5-1.2b-instruct:free", # Using a highly-available lightweight free model
                        "messages": messages,
                        "reasoning": {"enabled": True}
                    }),
                    timeout=120
                )
                
                print("\rAI> ", end="") # Clear [Thinking...]
                
                if response.status_code != 200:
                    print(f"API Error ({response.status_code}): {response.text}\n")
                    # Revert the appended message so we can retry if needed
                    messages.pop()
                    continue
                    
                resp_json = response.json()
                assistant_msg = resp_json['choices'][0]['message']
                
                reply = assistant_msg.get('content')
                print(f"{reply}\n")
                
                # Store the assistant response, preserving reasoning details as specified
                stored_reply = {
                    "role": "assistant",
                    "content": reply
                }
                
                if 'reasoning_details' in assistant_msg:
                    stored_reply['reasoning_details'] = assistant_msg.get('reasoning_details')
                    
                messages.append(stored_reply)
                
            except KeyboardInterrupt:
                print("\n[!] AI request interrupted by user.\n")
                if messages and messages[-1]["role"] == "user":
                    messages.pop()
            except Exception as e:
                print(f"\nError communicating with AI: {e}\n")
                # Clean up context on error
                if messages and messages[-1]["role"] == "user":
                    messages.pop()

if __name__ == "__main__":
    main()
