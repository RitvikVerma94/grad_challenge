"""The OCI chat model used by LangChain; credentials remain in the local profile."""
import json
from pathlib import Path
from app.mcp_tools import AssessmentError

SETTINGS = Path(__file__).resolve().parents[1] / 'oci_settings.json'


def load_config():
    import oci
    settings = json.loads(SETTINGS.read_text(encoding='utf-8'))
    path = Path(settings['config_file']).expanduser()
    if not path.is_file():
        raise AssessmentError('OCI config is missing. Complete local API-key setup in README.md.')
    try:
        config = oci.config.from_file(str(path), settings['profile'])
        oci.config.validate_config(config)
        if not Path(config['key_file']).expanduser().is_file():
            raise ValueError()
    except Exception:
        raise AssessmentError('OCI profile or private-key path is invalid. Check the local config file.') from None
    return settings, config


def create_model():
    import oci
    from langchain_oci import ChatOCIGenAI
    settings, config = load_config()
    try:
        client = oci.generative_ai_inference.GenerativeAiInferenceClient(
            config=config, service_endpoint=settings['endpoint'],
            retry_strategy=oci.retry.NoneRetryStrategy(), timeout=(10, 45))
        model = ChatOCIGenAI(client=client, model_id=settings['model_id'], provider='generic',
                            service_endpoint=settings['endpoint'],
                            compartment_id=settings['compartment_id'],
                            model_kwargs={'max_tokens': 2500, 'temperature': 0.2})
    except Exception:
        raise AssessmentError('OCI could not load the model or signing key. Check the local profile.') from None
    return model, client, settings['model_id']


if __name__ == '__main__':
    import argparse
    from langchain_core.tools import tool
    parser = argparse.ArgumentParser()
    parser.add_argument('--check-config', action='store_true')
    args = parser.parse_args()
    if args.check_config:
        load_config()
        print('OCI profile and private-key file found. No request sent.')
    else:
        @tool
        def connection_probe(value: int) -> dict:
            """Verify native tool calling using an integer; performs no network action."""
            return {'value': value}
        model, client, _ = create_model()
        try:
            import asyncio
            from langchain.agents import create_agent
            async def check():
                agent = create_agent(model=model, tools=[connection_probe],
                                     system_prompt='Call connection_probe with value 7, then briefly confirm success.')
                result = await agent.ainvoke({'messages':[{'role':'user','content':'Run the connection test.'}]})
                assert any(getattr(message,'tool_calls',[]) for message in result['messages'])
                await model.aclose()
            asyncio.run(check())
            print('OCI async LangChain agent/tool round trip succeeded. No assessment data was sent.')
        finally:
            client.base_client.session.close()
