import os

# Vulnerable code example for testing scanner capabilities
user_input = input("Enter command: ")
os.system(user_input)  # Command Injection vulnerability