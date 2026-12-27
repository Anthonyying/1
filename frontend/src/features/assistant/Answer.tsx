import Markdown from "react-markdown";
import { Link } from "react-router";
import type { AiAnswer } from "../../api/types";
import { SeverityBars } from "../../components/Severity";

/** Answers can quote attacker-written log text: no raw HTML, no remote images, no links. */
export function Answer({ answer }: { answer: AiAnswer }) {
  return (
    <div className="space-y-3" data-testid="ai-answer">
      <div className="answer break-words">
        <Markdown skipHtml disallowedElements={["img", "a"]} unwrapDisallowed>{answer.answer}</Markdown>
      </div>
      {answer.sources.length > 0 && (
        <div className="text-sm">
          <p className="text-muted">依據的警報</p>
          <ul className="mt-1 space-y-1">
            {answer.sources.map((source) => (
              <li key={source.alert_id}>
                <Link to={`/alerts/${source.alert_id}`} className="inline-flex items-baseline gap-2 break-words hover:underline"><SeverityBars severity={source.severity} />{source.title}</Link>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="text-[13px] text-muted">
        {answer.is_mock ? "模擬模式：依平台資料與固定規則產生，沒有使用語言模型。" : `由 ${answer.model} 產生，採取行動前請先核對證據。`}
      </p>
    </div>
  );
}
