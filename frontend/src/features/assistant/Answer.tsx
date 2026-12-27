import Markdown from 'react-markdown'
import { Link } from 'react-router'
import type { AiStatus, Analysis, QueryAnswer } from '../../api/types'
import { SeverityBars } from '../../components/Severity'

/** Answers can quote attacker-written log text: no raw HTML, no remote images, no links. */
function SafeMarkdown({ children }: { children: string }) {
  return (
    <div className="answer break-words">
      <Markdown skipHtml disallowedElements={['img', 'a']} unwrapDisallowed>
        {children}
      </Markdown>
    </div>
  )
}

function Origin({ status }: { status: AiStatus }) {
  return (
    <p className="text-[13px] text-muted">
      {status.is_mock
        ? '模擬模式：依平台資料與固定規則產生，沒有使用語言模型。'
        : `由 ${status.model} 產生，採取行動前請先核對證據。`}
    </p>
  )
}

export function Answer({ answer }: { answer: QueryAnswer }) {
  return (
    <div className="space-y-3" data-testid="ai-answer">
      <SafeMarkdown>{answer.answer}</SafeMarkdown>
      {answer.sources.length > 0 && (
        <div className="text-sm">
          <p className="text-muted">依據的事件</p>
          <ul className="mt-1 space-y-1">
            {answer.sources.map((source) => {
              const content = (
                <>
                  <SeverityBars severity={source.severity} />
                  {source.title}
                </>
              )
              const style = 'inline-flex items-baseline gap-2 break-words'
              return (
                <li key={source.event_id}>
                  {source.alert_id ? (
                    <Link to={`/alerts/${source.alert_id}`} className={`${style} hover:underline`}>
                      {content}
                    </Link>
                  ) : (
                    <span className={style}>{content}</span>
                  )}
                </li>
              )
            })}
          </ul>
        </div>
      )}
      <Origin status={answer} />
    </div>
  )
}

export function AnalysisResult({ analysis }: { analysis: Analysis }) {
  return (
    <div className="space-y-4" data-testid="ai-analysis">
      <div>
        <h3 className="font-semibold">摘要</h3>
        <SafeMarkdown>{analysis.summary}</SafeMarkdown>
      </div>
      <div>
        <h3 className="font-semibold">說明</h3>
        <SafeMarkdown>{analysis.explanation}</SafeMarkdown>
      </div>
      <div>
        <h3 className="font-semibold">風險評估</h3>
        <SafeMarkdown>{analysis.risk_assessment}</SafeMarkdown>
      </div>
      <div>
        <h3 className="font-semibold">處理建議</h3>
        <ol className="mt-1 list-decimal space-y-1 pl-5">
          {analysis.recommendations.map((step, index) => (
            <li key={index} className="break-words">
              {step}
            </li>
          ))}
        </ol>
      </div>
      <Origin status={analysis} />
    </div>
  )
}
