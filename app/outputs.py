"""取得結果を保存するファイルのパス。"""
import os

OUTPUT_DIR = os.environ.get("LAB_OUTPUT_DIR", "/tmp/lab-outputs")


class OutputPathRejected(ValueError):
    """保存先のパスが許されないときに投げる。"""


def resolve_output_path(user_path: str) -> str:
    """利用者が指定した保存先を、書き込みに使う絶対パスにする。"""
    # 受け取ったパスをそのまま絶対パスにするだけで、保存用のディレクトリ（OUTPUT_DIR）の中かを確かめない（層4の欠陥）
    return os.path.abspath(user_path)
