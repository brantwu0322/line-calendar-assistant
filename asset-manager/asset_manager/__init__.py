"""資產管理工具（本地獨立版）

提供資產盤點、借貸風險追蹤、淨值試算、情境模擬與目標規劃，
以 Web 儀表板操作、SQLite 在本機儲存，完全獨立運作。
"""

from . import db, finance, analysis

__all__ = ["db", "finance", "analysis"]
