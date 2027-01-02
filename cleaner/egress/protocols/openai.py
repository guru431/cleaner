"""OpenAI-совместимый протокол: POST {адрес}/chat/completions, ответ — события «data: {…}», конец — «data: [DONE]»."""
from cleaner.native import rust

request = rust.openai_provider.request
text = rust.openai_provider.text
finished = rust.openai_provider.finished
_choice = rust.agent_choice
finish_reason = rust.openai_provider.finish_reason
