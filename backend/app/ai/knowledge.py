"""Defensive guidance per alert type, used by the mock provider."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Playbook:
    label: str
    keywords: tuple[str, ...]
    meaning: str
    benign: str
    contain: tuple[str, ...]
    prevent: tuple[str, ...]


PLAYBOOKS: dict[str, Playbook] = {
    "brute_force": Playbook(
        label="暴力破解",
        keywords=("暴力破解", "爆破", "猜密碼", "brute force", "brute_force"),
        meaning="同一來源在短時間內多次登入失敗，像是有人用程式逐一嘗試密碼。",
        benign="密碼剛變更、但自動化程式仍使用舊密碼，也會產生相同的現象。",
        contain=(
            "確認失敗之後是否有登入成功；若有，將該帳號視為已外洩，立即停用並撤銷工作階段。",
            "在防火牆暫時封鎖來源 IP，並記錄封鎖時間。",
            "重設被嘗試帳號的密碼。",
        ),
        prevent=(
            "對登入啟用多因素驗證。",
            "SSH 改用金鑰登入，並停用 root 密碼登入。",
            "設定登入失敗次數上限與延遲。",
        ),
    ),
    "anomalous_login": Playbook(
        label="異常登入",
        keywords=("異常登入", "可疑登入", "anomalous login", "anomalous_login"),
        meaning="登入的時間、來源或行為與該帳號平時不同，帳號可能遭他人使用。",
        benign="出差、更換網路或臨時加班，也會讓登入看起來異常。",
        contain=(
            "用另一個管道（例如電話）向帳號擁有者確認是否為本人。",
            "無法確認時，先撤銷工作階段並重設密碼。",
            "檢查登入後的操作紀錄，尋找權限變更或資料匯出。",
        ),
        prevent=("對遠端登入啟用多因素驗證。", "限制管理帳號可登入的來源網段。"),
    ),
    "suspicious_ip": Playbook(
        label="可疑 IP",
        keywords=("可疑 ip", "可疑來源", "惡意 ip", "suspicious ip", "suspicious_ip"),
        meaning="這個來源 IP 的行為累積了多項風險訊號，例如接觸多個帳號或大量不存在的路徑。",
        benign="公司內部的弱點掃描或監控服務也可能有類似行為。",
        contain=(
            "確認 IP 是否屬於內部服務或合作夥伴。",
            "不屬於已知來源時，在防火牆或 WAF 封鎖。",
            "用這個 IP 搜尋其他日誌，確認它還接觸過哪些系統。",
        ),
        prevent=("只對外開放必要的連接埠。", "定期檢查對外服務的存取規則。"),
    ),
    "request_flood": Playbook(
        label="大量請求",
        keywords=("大量請求", "請求暴增", "ddos", "request flood", "request_flood"),
        meaning="短時間內收到遠多於平常的請求，可能是自動化工具、爬蟲或阻斷服務攻擊。",
        benign="行銷活動、搜尋引擎爬蟲或用戶端重試錯誤也會造成請求暴增。",
        contain=(
            "檢查服務的回應時間與錯誤率，確認是否已受影響。",
            "對來源套用速率限制；確認為惡意後再封鎖。",
            "查看被請求的路徑，判斷是否針對登入或搜尋等高成本功能。",
        ),
        prevent=("在 Nginx 或 WAF 設定速率限制。", "對靜態內容使用快取或 CDN。"),
    ),
    "traffic_anomaly": Playbook(
        label="異常流量",
        keywords=("異常流量", "流量異常", "traffic anomaly", "traffic_anomaly"),
        meaning="機器學習模型判斷這段流量與平常的模式不同。這是統計上的差異，不代表已確認是攻擊。",
        benign="新功能上線、排程備份或業務高峰都可能改變流量模式。",
        contain=(
            "對照同一時段的部署、備份與排程紀錄。",
            "找出流量最大的來源和目的，確認是否有未預期的資料外傳。",
            "無法解釋時，隔離相關主機並保留日誌。",
        ),
        prevent=("限制伺服器對外連線的目的地。", "業務模式改變後，重新訓練偵測模型。"),
    ),
    "behavior_anomaly": Playbook(
        label="異常行為",
        keywords=("異常行為", "行為異常", "behavior anomaly", "behavior_anomaly"),
        meaning="帳號或主機的行為與過去的紀錄不同。這是統計上的差異，不代表已確認是攻擊。",
        benign="職務調整、新專案或新工具都可能改變一個帳號的使用習慣。",
        contain=(
            "向帳號擁有者或主機負責人確認這項活動。",
            "檢查同一帳號是否有權限變更或大量存取資料。",
            "無法解釋時，撤銷工作階段並保留相關日誌。",
        ),
        prevent=("套用最小權限原則。", "定期檢查帳號權限與閒置帳號。"),
    ),
}

GENERIC = Playbook(
    label="安全事件",
    keywords=(),
    meaning="偵測引擎認為這項活動偏離正常行為。",
    benign="維護作業或設定變更也可能觸發警報。",
    contain=(
        "核對偵測證據與原始日誌。",
        "確認受影響的帳號與主機。",
        "確認為惡意後，封鎖來源並保留證據。",
    ),
    prevent=("套用最小權限原則。", "定期更新系統並檢查日誌收集是否完整。"),
)


def playbook_for(alert_type: str) -> Playbook:
    return PLAYBOOKS.get(alert_type, GENERIC)
