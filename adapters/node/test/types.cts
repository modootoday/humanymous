import api = require('@modootoday/humanymous');
api.express({installation:'test',tenant:'t',origin:'o',revision:'r',routes:['/'],socketPath:'/run/decision.sock',credential:'a'.repeat(32)});
