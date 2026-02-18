from sqlalchemy import create_engine, Column, Integer, String, Enum
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import os

MYSQL_USER = os.getenv("AI4BMI_DB_USER", "root")
MYSQL_PW = os.getenv("AI4BMI_DB_PW", "root")
MYSQL_HOST = os.getenv("AI4BMI_DB_HOST", "localhost")
MYSQL_DB = os.getenv("AI4BMI_DB_NAME", "ai4bmi_secure")

SQLALCHEMY_DATABASE_URL = f"mysql+pymysql://{MYSQL_USER}:{MYSQL_PW}@{MYSQL_HOST}/{MYSQL_DB}"
engine = create_engine(SQLALCHEMY_DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(Enum('admin', 'user'), nullable=False, default='user')

def get_user_by_username(db, username):
    return db.query(User).filter(User.username == username).first()
