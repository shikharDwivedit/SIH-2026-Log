try {
  const dotenv = await import('dotenv');
  dotenv.config();
} catch {
  // Environment variables loaded natively by Node.js or OS environment
}

export const config = {
  port: Number(process.env.PORT || 8080),
  host: process.env.HOST || '0.0.0.0',
  databasePath: process.env.DATABASE_PATH || 'data/ulpf.sqlite',
  mlStoragePath: process.env.ML_STORAGE_PATH || 'data/ml-model-state.json',
  pythonMlServiceUrl: process.env.PYTHON_ML_SERVICE_URL || 'http://localhost:5000',
  mlThreshold: Number(process.env.ML_THRESHOLD || 0.65),
  logLevel: process.env.LOG_LEVEL || 'info',
};
