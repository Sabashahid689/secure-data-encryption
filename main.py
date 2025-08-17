import streamlit as st
from cryptography.fernet import Fernet
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64
import io

st.set_page_config(page_title="🔐 Secure Data Encryption", layout="centered")

st.title("🔐 Secure Data Encryption & Decryption")

# Sidebar
st.sidebar.header("Settings")
mode = st.sidebar.radio("Choose mode", ["Encrypt", "Decrypt"])
algorithm = st.sidebar.selectbox("Algorithm", ["Fernet (AES-128)", "AES (CBC Mode)"])

# --- Fernet Helpers ---
def generate_fernet_key():
    return Fernet.generate_key()

def encrypt_fernet(message, key):
    return Fernet(key).encrypt(message.encode())

def decrypt_fernet(token, key):
    return Fernet(key).decrypt(token).decode()

# --- AES CBC Helpers ---
def pad(data):
    return data + b"\0" * (AES.block_size - len(data) % AES.block_size)

def encrypt_aes(message, key):
    message = pad(message.encode())
    iv = get_random_bytes(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return base64.b64encode(iv + cipher.encrypt(message))

def decrypt_aes(ciphertext, key):
    raw = base64.b64decode(ciphertext)
    iv = raw[:AES.block_size]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = cipher.decrypt(raw[AES.block_size:])
    return decrypted.rstrip(b"\0").decode()

# Input options
data_input = st.text_area("Enter your text here:")
file_upload = st.file_uploader("Or upload a file", type=["txt"])

if file_upload:
    data_input = file_upload.read().decode()

# Generate / Enter Key
st.subheader("🔑 Key Management")
if algorithm == "Fernet (AES-128)":
    if st.button("Generate New Key"):
        st.session_state["fernet_key"] = generate_fernet_key()
    key = st.text_input("Enter Fernet Key:", st.session_state.get("fernet_key", "").decode() if "fernet_key" in st.session_state else "")
elif algorithm == "AES (CBC Mode)":
    key = st.text_input("Enter AES Key (16/24/32 bytes):")
    if not key:
        key = "thisis16byteskey"  # default (for testing)

# Process
if st.button(f"{mode} Now"):
    if not data_input:
        st.warning("Please enter text or upload a file!")
    else:
        try:
            if algorithm == "Fernet (AES-128)":
                if mode == "Encrypt":
                    result = encrypt_fernet(data_input, key.encode())
                else:
                    result = decrypt_fernet(data_input, key.encode())
            else:
                aes_key = key.encode()
                if mode == "Encrypt":
                    result = encrypt_aes(data_input, aes_key)
                else:
                    result = decrypt_aes(data_input, aes_key)

            st.success(f"{mode}ion Successful ✅")
            st.code(result, language="text")

            # Download option
            b_result = result if isinstance(result, bytes) else result.encode()
            st.download_button(
                label="📥 Download Result",
                data=b_result,
                file_name="result.txt",
                mime="text/plain"
            )
        except Exception as e:
            st.error(f"Error: {e}")
