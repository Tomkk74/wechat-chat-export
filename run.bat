@echo off
chcp 65001 >nul
cd /d "%~dp0"

net session >nul 2>&1
if %errorlevel% neq 0 (
  echo 正在请求管理员权限...
  powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

echo 检查依赖...
python -c "import Crypto" 2>nul
if errorlevel 1 (
  echo 安装 pycryptodome / zstandard ...
  python -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
)

echo 启动微信聊天记录导出工具...
python main.py
if errorlevel 1 pause
