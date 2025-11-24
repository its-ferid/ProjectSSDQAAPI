from sqlalchemy import Column, Integer, String
from .database import Base
from .security import encrypt_data, decrypt_data, hash_email

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    hashed_password = Column(String, nullable=False)

    # Encrypted email stored in DB
    _email = Column("email", String, nullable=False)

    # SHA-256 hashed email for lookup
    email_hash = Column(String, unique=True, nullable=False)

    # --- RBAC ROLE FIELD ---
    # Possible values: "user", "admin"
    role = Column(String, nullable=False, default="user")

    # Property to return decrypted email
    @property
    def email(self):
        return decrypt_data(self._email)

    # Setter encrypts email and stores hash
    @email.setter
    def email(self, value):
        self._email = encrypt_data(value)
        self.email_hash = hash_email(value)
