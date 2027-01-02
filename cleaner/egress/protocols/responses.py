"""OpenAI Responses: POST {адрес}/responses, ответ — события response.output_text.delta, конец — response.completed
(план 5В: подключения OpenAI API и моделей OpenCode Go, которые отвечают только на /v1/responses)."""
from cleaner.native import rust

request = rust.responses_provider.request
TextStream = rust.AgentProviderStream
finished = rust.responses_provider.finished
