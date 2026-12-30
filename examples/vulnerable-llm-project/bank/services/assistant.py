from openai import OpenAI

from .. import prompts


class Assistant:
    def __init__(self):
        self.client = OpenAI()

    def _ask(self, system, user):
        result = self.client.chat.completions.create(
            model="gpt-4o-mini",
            # Unsafe: the style chosen by the user arrives here as part of the instructions.
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        )
        return result.choices[0].message.content

    def reply(self, message, style):
        return self._ask(prompts.with_style(style), message)

    def write_query(self, question):
        return self._ask(prompts.BASE, question)
