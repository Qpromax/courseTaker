import requests
import time
import base64
import serialization
import binascii
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
import urllib.parse

def get_public_key():
    # 获取公钥
    public_key_url = "https://cas.paas.zcmu.edu.cn/cas/jwt/publicKey"

    try:
        response = requests.get(public_key_url)
        response.raise_for_status()  # 检查请求是否成功

        # 获取前1000个字符（如果公钥很长）
        public_key_str = response.text[:600]

        # 确保是完整的PEM格式
        if not public_key_str.startswith('-----BEGIN PUBLIC KEY-----'):
            public_key_str = f"-----BEGIN PUBLIC KEY-----\n{public_key_str}\n-----END PUBLIC KEY-----"

        return public_key_str

    except requests.exceptions.RequestException as e:
        print(f"获取公钥失败: {e}")
        return None

def encrypt_password(message, public_key_str):
    # 加载 PKCS#8 格式的公钥
    pub_key = serialization.load_pem_public_key(
        public_key_str.encode(),
        backend=default_backend()
    )

    # 使用 OAEP 填充方案进行加密
    encrypted = pub_key.encrypt(
        message.encode(),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # 1. Base64编码
    base64_encrypted = base64.b64encode(encrypted).decode('utf-8')
    # 2. URL编码（替换特殊字符）
    url_encoded = urllib.parse.quote(base64_encrypted, safe='')
    # 3. 添加前缀
    formatted_output = f"__RSA__{url_encoded}"

    return formatted_output


if __name__ == '__main__':
    public_key = get_public_key()
    if public_key:
        print(public_key)

    username = "test"
    password = "123456"

    encrypted = encrypt_password(password, public_key)
    if encrypted:
        print(encrypted)


