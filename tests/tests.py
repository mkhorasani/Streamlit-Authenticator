"""
Script description: This script imports tests the Streamlit-Authenticator package. 

Libraries imported:
-------------------
- streamlit: Framework used to build pure Python web applications.
"""

from streamlit.testing.v1 import AppTest

from streamlit_authenticator.models.authentication_model import AuthenticationModel
from streamlit_authenticator.utilities import Helpers

def test_login():
    at = AppTest.from_file('tests/app.py').run()
    at.text_input[0].input('jsmith').run()
    at.text_input[1].input('abc').run()
    at.button[0].click().run()
    assert 'jsmith' in at.session_state['username']

def test_file_backed_pre_authorized_registration(tmp_path):
    config_path = str(tmp_path / 'config.yaml')
    first_email = 'first@example.com'
    second_email = 'second@example.com'
    Helpers.write_config_file(config_path, {
        'credentials': {'usernames': {}},
        'pre-authorized': {'emails': [first_email, second_email]},
    })

    model = AuthenticationModel(path=config_path)
    assert model.register_user('First', 'Tester', first_email, 'first', 'test-password', '') == (
        first_email, 'first', 'First Tester'
    )
    first_config = Helpers.read_config_file(config_path)

    model = AuthenticationModel(path=config_path)
    assert model.register_user('Second', 'Tester', second_email, 'second', 'test-password', '') == (
        second_email, 'second', 'Second Tester'
    )
    assert first_config['pre-authorized'] == {'emails': [second_email]}
    assert Helpers.read_config_file(config_path)['pre-authorized'] == {'emails': []}
