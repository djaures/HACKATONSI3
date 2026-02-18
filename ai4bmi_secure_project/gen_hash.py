import bcrypt

# Génère les hash bcrypt pour les mots de passe initiaux
admin_pw = b"admin123"
user_pw = b"user123"

admin_hash = bcrypt.hashpw(admin_pw, bcrypt.gensalt()).decode()
user_hash = bcrypt.hashpw(user_pw, bcrypt.gensalt()).decode()

print('admin:', admin_hash)
print('user:', user_hash)
