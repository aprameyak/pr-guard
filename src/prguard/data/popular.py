NPM = frozenset(
    """
react react-dom vue angular lodash underscore express axios request moment dayjs chalk commander
debug async bluebird webpack babel-core typescript eslint prettier jest mocha chai sinon jquery
bootstrap next nuxt svelte redux react-redux rxjs uuid yargs minimist inquirer glob rimraf
mkdirp fs-extra semver tslib core-js classnames prop-types body-parser cors dotenv mongoose
mongodb mysql mysql2 pg sequelize socket.io ws cheerio puppeteer playwright cypress vite rollup
esbuild tailwindcss postcss autoprefixer sass less styled-components emotion zod yup joi ajv
jsonwebtoken bcrypt bcryptjs passport helmet morgan nodemon pm2 winston pino cross-env husky
lint-staged concurrently npm-run-all colors ora node-fetch isomorphic-fetch got superagent
form-data formidable multer sharp jimp date-fns luxon immer ramda d3 three chart.js
""".split()
)
PYPI = frozenset(
    """
requests urllib3 numpy pandas scipy matplotlib seaborn scikit-learn tensorflow torch torchvision
keras flask django fastapi uvicorn gunicorn sqlalchemy psycopg2 pymongo redis celery boto3
botocore awscli pyyaml jinja2 click pytest tox coverage black flake8 pylint mypy isort ruff
pydantic httpx aiohttp beautifulsoup4 lxml selenium pillow opencv-python cryptography paramiko
setuptools wheel pip virtualenv six certifi idna chardet charset-normalizer packaging attrs
typing-extensions python-dateutil pytz tqdm rich colorama tabulate openpyxl xlrd xlsxwriter
sympy networkx nltk spacy transformers openai anthropic langchain jupyter notebook ipython
pexpect psutil docker kubernetes terraform ansible fabric invoke markdown pygments sphinx
""".split()
)
CARGO = frozenset(
    """
serde serde_json tokio rand regex clap anyhow thiserror log env_logger chrono reqwest hyper
futures async-std lazy_static once_cell itertools rayon bytes syn quote proc-macro2 libc
bitflags uuid url base64 sha2 hex num_cpus tracing tracing-subscriber actix-web axum tower
""".split()
)
GO = frozenset(
    """
github.com/gin-gonic/gin github.com/gorilla/mux github.com/stretchr/testify github.com/spf13/cobra
github.com/spf13/viper github.com/sirupsen/logrus github.com/go-sql-driver/mysql github.com/lib/pq
github.com/google/uuid github.com/golang/protobuf google.golang.org/grpc golang.org/x/net
golang.org/x/crypto golang.org/x/sys gopkg.in/yaml.v3 github.com/pkg/errors go.uber.org/zap
""".split()
)

BY_ECOSYSTEM = {"npm": NPM, "pypi": PYPI, "cargo": CARGO, "go": GO}
