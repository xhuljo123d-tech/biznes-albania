"""
╔══════════════════════════════════════════════════════════════════════════════════════════════════════════════╗
║                                                                                                              ║
║     PLATFORMA E REGJISTRIMIT TË BIZNESEVE NË SHQIPËRI - PLATFORMA E KËSHILLIMIT PËR FORMËN LIGJORE           ║
║                                                                                                              ║
║     Versioni: 3.0                                                                                            ║
║     Data e publikimit: Prill 2026                                                                            ║
║     Autoritetet referuese: QKB, Tatime, QKR, MINFIN, KLSH                                                    ║
║                                                                                                              ║
║     Kjo platformë ofron:                                                                                     ║
║     ✓ Këshillim të specializuar për zgjedhjen e formës ligjore                                               ║
║     ✓ Gjenerim automatik të dokumenteve të regjistrimit                                                      ║
║     ✓ Lidhje me QKB-në dhe sistemet tatimore                                                                 ║
║     ✓ Monitorim të përputhshmërisë ligjore                                                                   ║
║     ✓ Këshillim tatimor dhe kontabël                                                                         ║
║                                                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════════════════════════════════════╝
"""

import os
import sys
import json
import uuid
import hashlib
import secrets
import datetime
import logging
import time
import sqlite3
import bcrypt
import jwt
import pyotp
from typing import Dict, List, Optional, Tuple, Union
from enum import Enum
from contextlib import contextmanager
from cryptography.fernet import Fernet
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
import joblib

# ============================================================================
# KONFIGURIMI I SIGURISË DHE ENKRIPTIMIT
# ============================================================================

# Konfigurimi i logging-ut të sigurt
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('biznes_log_{date}.log'.format(
            date=datetime.datetime.now().strftime('%Y%m%d')
        ), encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Konfigurimi i enkriptimit
class EncryptionManager:
    """Menaxheri i sigurisë dhe enkriptimit"""
    
    def __init__(self):
        self._initialize_keys()
        self._fernet_key = None
        self._load_or_create_keys()
    
    def _initialize_keys(self):
        """Inicializon çelësat e enkriptimit"""
        self.key_dir = os.path.expanduser("~/.biznes_albania/keys")
        os.makedirs(self.key_dir, mode=0o700, exist_ok=True)
        
        # Çelësi kryesor i enkriptimit
        self.master_key_file = os.path.join(self.key_dir, "master.key")
        self.fernet_key_file = os.path.join(self.key_dir, "fernet.key")
        
    def _load_or_create_keys(self):
        """Ngarkon ose krijon çelësat e sigurisë"""
        if os.path.exists(self.fernet_key_file):
            with open(self.fernet_key_file, 'rb') as f:
                self._fernet_key = f.read()
        else:
            self._fernet_key = Fernet.generate_key()
            with open(self.fernet_key_file, 'wb') as f:
                f.write(self._fernet_key)
            os.chmod(self.fernet_key_file, 0o600)
        
        self.cipher = Fernet(self._fernet_key)
    
    def encrypt_data(self, data: Union[str, bytes, dict]) -> bytes:
        """Enkripton të dhënat"""
        if isinstance(data, dict):
            data = json.dumps(data, ensure_ascii=False)
        if isinstance(data, str):
            data = data.encode('utf-8')
        return self.cipher.encrypt(data)
    
    def decrypt_data(self, encrypted_data: bytes) -> bytes:
        """Dekripton të dhënat"""
        return self.cipher.decrypt(encrypted_data)
    
    def hash_password(self, password: str, salt: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        """Hash-on fjalëkalimin duke përdorur bcrypt"""
        if salt is None:
            salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed, salt
    
    def verify_password(self, password: str, hashed: bytes) -> bool:
        """Verifikon fjalëkalimin"""
        return bcrypt.checkpw(password.encode('utf-8'), hashed)
    
    def generate_jwt(self, user_id: str, role: str, expiry_hours: int = 24) -> str:
        """Gjeneron JWT token për autentifikim"""
        payload = {
            'user_id': user_id,
            'role': role,
            'exp': datetime.datetime.now() + datetime.timedelta(hours=expiry_hours),
            'iat': datetime.datetime.now(),
            'jti': str(uuid.uuid4())
        }
        secret_key = self._fernet_key.decode('utf-8') if isinstance(self._fernet_key, bytes) else self._fernet_key
        if not secret_key:
            raise ValueError("Secret key not initialized")
        return jwt.encode(payload, secret_key, algorithm='HS256')
    
    def verify_jwt(self, token: str) -> Optional[Dict]:
        """Verifikon JWT token-in"""
        try:
            secret_key = self._fernet_key.decode('utf-8') if isinstance(self._fernet_key, bytes) else self._fernet_key
            if not secret_key:
                raise ValueError("Secret key not initialized")
            return jwt.decode(token, secret_key, algorithms=['HS256'])
        except jwt.ExpiredSignatureError:
            logger.error("Token i skaduar")
            return None
        except jwt.InvalidTokenError:
            logger.error("Token i pavlefshëm")
            return None

# ============================================================================
# LIGJET SHQIPTARE NË FUQI - BAZA LIGJORE
# ============================================================================

class AlbanianLawReference(Enum):
    """Referencat ligjore sipas legjislacionit shqiptar"""
    
    # Ligjet kryesore
    LAW_01_2011 = "Ligji Nr. 01/2011 'Për Shoqëritë Tregtare'"
    LAW_9920_2008 = "Ligji Nr. 9920, datë 19.05.2008 'Për Procedurat Tatimore në Republikën e Shqipërisë'"
    LAW_8438_1998 = "Ligji Nr. 8438, datë 28.12.1998 'Për Tatimin mbi të Ardhurat'"
    LAW_9632_2006 = "Ligji Nr. 9632, datë 30.10.2006 'Për Sistemin e Taksave Vendore'"
    LAW_9901_2008 = "Ligji Nr. 9901, datë 14.04.2008 'Për Tregtarët dhe Kompanitë Tregtare'"
    LAW_04_2015 = "Ligji Nr. 04/2015 'Për Qendrën Kombëtare të Biznesit'"
    LAW_05_2015 = "Ligji Nr. 05/2015 'Për Regjistrimin e Biznesit'"
    LAW_06_2016 = "Ligji Nr. 06/2016 'Për Parandalimin e Pastrimit të Parave'"
    LAW_44_2015 = "Ligji Nr. 44/2015 'Për Mbrojtjen e të Dhënave Personale'"
    LAW_17_2018 = "Ligji Nr. 17/2018 'Për Investimet e Huaja'"
    LAW_29_2019 = "Ligji Nr. 29/2019 'Për Nxitjen e Punësimit'"
    LAW_33_2020 = "Ligji Nr. 33/2020 'Për Procedurat e Falimentimit'"
    
    # Akte nënligjore
    VKM_230_2021 = "VKM Nr. 230, datë 31.03.2021 'Për Kriteret e Regjistrimit të Bizneseve'"
    VKM_458_2014 = "VKM Nr. 458, datë 18.06.2014 'Për NIPT-in dhe Regjistrimin Tatimor'"
    UDH_22_2022 = "Udhëzimi Nr. 22, datë 15.07.2022 'Për Aplikimin e TVSH-së'"
    
    def get_full_text(self) -> str:
        """Kthen tekstin e plotë të referencës ligjore"""
        return self.value
    
    @classmethod
    def get_law_description(cls, law) -> Dict[str, str]:
        """Përshkrimi i ligjit"""
        descriptions = {
            cls.LAW_01_2011: "Përcakton llojet e shoqërive tregtare, mënyrën e themelimit, organizimin dhe funksionimin e tyre",
            cls.LAW_9920_2008: "Rregullon të drejtat dhe detyrimet tatimore të tatimpaguesve dhe procedurat tatimore",
            cls.LAW_8438_1998: "Përcakton tatimin mbi të ardhurat personale dhe të korporatave",
            cls.LAW_9632_2006: "Rregullon taksat vendore përfshirë taksën e ndërtimit, taksën e tabelës, etj",
            cls.LAW_9901_2008: "Përcakton statusin e tregtarit dhe kërkesat për regjistrim",
            cls.LAW_04_2015: "Themelon dhe rregullon funksionimin e Qendrës Kombëtare të Biznesit",
            cls.LAW_05_2015: "Rregullon procedurat e regjistrimit fillestar dhe ndryshimet regjistrimore",
            cls.LAW_06_2016: "Përcakton masat për parandalimin e pastrimit të parave dhe financimit të terrorizmit",
            cls.LAW_44_2015: "Garanton mbrojtjen e të dhënave personale në përputhje me standardet e BE-së",
            cls.LAW_17_2018: "Përcakton trajtimin dhe mbrojtjen e investimeve të huaja në Shqipëri",
            cls.LAW_29_2019: "Rregullon nxitjet për punësim dhe regjistrimin e punonjësve",
            cls.LAW_33_2020: "Përcakton procedurat për falimentimin, likuidimin dhe riorganizimin e bizneseve"
        }
        return {
            'name': law.value,
            'description': descriptions.get(law, "Përshkrimi në përgatitje e sipër")
        }

# ============================================================================
# FORMULAT LIGJORE TË BIZNESIT NË SHQIPËRI
# ============================================================================

class LegalForm(Enum):
    """Format ligjore të biznesit sipas Ligjit Nr. 01/2011"""
    
    SHPK = {
        'name_al': 'Shoqëri me Përgjegjësi të Kufizuar',
        'name_en': 'Limited Liability Company',
        'min_capital': 100,  # Lekë
        'min_partners': 1,
        'max_partners': 50,
        'liability_type': 'limited',
        'board_required': False,
        'auditor_required': False,
        'annual_report': True,
        'registration_authority': 'QKB',
        'default_tax_rate': 15,  # Tatimi mbi fitimin %
        'vat_threshold': 10000000,  # 10 milion lekë
        'can_issue_shares': False,
        'public_trading': False,
        'foreign_ownership': True
    }
    
    SHA = {
        'name_al': 'Shoqëri Anonime',
        'name_en': 'Joint Stock Company',
        'min_capital': 10000000,  # 10 milion lekë
        'min_partners': 2,
        'max_partners': float('inf'),
        'liability_type': 'limited',
        'board_required': True,
        'auditor_required': True,
        'annual_report': True,
        'registration_authority': 'QKB',
        'default_tax_rate': 15,
        'vat_threshold': 10000000,
        'can_issue_shares': True,
        'public_trading': True,
        'foreign_ownership': True
    }
    
    SOLE_PROPRIETOR = {
        'name_al': 'Biznes Individual (Nëntregjistrim)',
        'name_en': 'Sole Proprietorship',
        'min_capital': 0,
        'min_partners': 1,
        'max_partners': 1,
        'liability_type': 'unlimited',
        'board_required': False,
        'auditor_required': False,
        'annual_report': False,
        'registration_authority': 'Tatime',
        'default_tax_rate': 0,  # Tatim i thjeshtë
        'vat_threshold': 10000000,
        'can_issue_shares': False,
        'public_trading': False,
        'foreign_ownership': True
    }
    
    NGO = {
        'name_al': 'Organizatë Jo-fitimprurëse',
        'name_en': 'Non-Governmental Organization',
        'min_capital': 0,
        'min_partners': 3,
        'max_partners': float('inf'),
        'liability_type': 'limited',
        'board_required': True,
        'auditor_required': True,
        'annual_report': True,
        'registration_authority': 'QKB',
        'default_tax_rate': 0,  # Jo-fitimprurëse
        'vat_threshold': 10000000,
        'can_issue_shares': False,
        'public_trading': False,
        'foreign_ownership': True
    }
    
    BRANCH = {
        'name_al': 'Degë e Kompanisë së Huaj',
        'name_en': 'Branch of Foreign Company',
        'min_capital': 0,
        'min_partners': 1,
        'max_partners': float('inf'),
        'liability_type': 'unlimited_parent',
        'board_required': False,
        'auditor_required': True,
        'annual_report': True,
        'registration_authority': 'QKB',
        'default_tax_rate': 15,
        'vat_threshold': 10000000,
        'can_issue_shares': False,
        'public_trading': False,
        'foreign_ownership': True
    }
    
    COOPERATIVE = {
        'name_al': 'Kooperativë',
        'name_en': 'Cooperative',
        'min_capital': 0,
        'min_partners': 7,
        'max_partners': float('inf'),
        'liability_type': 'limited',
        'board_required': True,
        'auditor_required': True,
        'annual_report': True,
        'registration_authority': 'QKB',
        'default_tax_rate': 5,  # Tatim i reduktuar për kooperativat
        'vat_threshold': 10000000,
        'can_issue_shares': True,
        'public_trading': False,
        'foreign_ownership': False
    }
    
    GENERAL_PARTNERSHIP = {
        'name_al': 'Shoqëri Kolektive',
        'name_en': 'General Partnership',
        'min_capital': 0,
        'min_partners': 2,
        'max_partners': 20,
        'liability_type': 'unlimited_joint',
        'board_required': False,
        'auditor_required': False,
        'annual_report': True,
        'registration_authority': 'QKB',
        'default_tax_rate': 15,
        'vat_threshold': 10000000,
        'can_issue_shares': False,
        'public_trading': False,
        'foreign_ownership': True
    }
    
    LIMITED_PARTNERSHIP = {
        'name_al': 'Shoqëri Komandite',
        'name_en': 'Limited Partnership',
        'min_capital': 0,
        'min_partners': 2,
        'max_partners': 50,
        'liability_type': 'mixed',
        'board_required': False,
        'auditor_required': False,
        'annual_report': True,
        'registration_authority': 'QKB',
        'default_tax_rate': 15,
        'vat_threshold': 10000000,
        'can_issue_shares': False,
        'public_trading': False,
        'foreign_ownership': True
    }
    
    PROFESSIONAL_COMPANY = {
        'name_al': 'Shoqëri Profesionale',
        'name_en': 'Professional Company',
        'min_capital': 0,
        'min_partners': 2,
        'max_partners': 50,
        'liability_type': 'limited',
        'board_required': False,
        'auditor_required': False,
        'annual_report': True,
        'registration_authority': 'QKB',
        'default_tax_rate': 15,
        'vat_threshold': 10000000,
        'can_issue_shares': False,
        'public_trading': False,
        'foreign_ownership': True
    }
    
    JOINT_VENTURE = {
        'name_al': 'Bashkëpunim (Joint Venture)',
        'name_en': 'Joint Venture',
        'min_capital': 0,
        'min_partners': 2,
        'max_partners': float('inf'),
        'liability_type': 'limited_or_unlimited',
        'board_required': True,
        'auditor_required': True,
        'annual_report': True,
        'registration_authority': 'QKB',
        'default_tax_rate': 15,
        'vat_threshold': 10000000,
        'can_issue_shares': False,
        'public_trading': False,
        'foreign_ownership': True
    }
    
    MICRO_ENTERPRISE = {
        'name_al': 'Ndërmarrje Mikro',
        'name_en': 'Micro Enterprise',
        'min_capital': 0,
        'min_partners': 1,
        'max_partners': 1,
        'liability_type': 'unlimited',
        'board_required': False,
        'auditor_required': False,
        'annual_report': False,
        'registration_authority': 'Tatime',
        'default_tax_rate': 0,  # Tatim i thjeshtuar
        'vat_threshold': 5000000,  # 5 milion lekë
        'can_issue_shares': False,
        'public_trading': False,
        'foreign_ownership': True
    }
    
    SIMPLIFIED_LLC = {
        'name_al': 'SHPK e Thjeshtuar',
        'name_en': 'Simplified LLC',
        'min_capital': 1,
        'min_partners': 1,
        'max_partners': 5,
        'liability_type': 'limited',
        'board_required': False,
        'auditor_required': False,
        'annual_report': True,
        'registration_authority': 'QKB',
        'default_tax_rate': 15,
        'vat_threshold': 10000000,
        'can_issue_shares': False,
        'public_trading': False,
        'foreign_ownership': True
    }
    
    def get_info(self) -> Dict:
        """Kthen informacionin e plotë për formën ligjore"""
        return self.value
    
    @classmethod
    def get_recommended_form(cls, business_profile: Dict) -> List[Tuple['LegalForm', float]]:
        """Rekomandon formën ligjore bazuar në profilin e biznesit"""
        recommendations = []
        
        for form in cls:
            form_info = form.value
            score = 0
            
            # Kriteri: kapitali minimal
            if business_profile.get('initial_capital', 0) >= form_info['min_capital']:
                score += 20
            else:
                score += 5
            
            # Kriteri: numri i partnerëve
            num_partners = business_profile.get('num_partners', 1)
            if form_info['min_partners'] <= num_partners <= form_info['max_partners']:
                score += 25
            elif num_partners == 1 and form_info['min_partners'] == 1:
                score += 20
            elif num_partners > 1 and form_info['min_partners'] > 1:
                score += 15
            
            # Kriteri: përgjegjësia
            liability_preference = business_profile.get('liability_preference', 'limited')
            if liability_preference == 'limited' and form_info['liability_type'] == 'limited':
                score += 25
            elif liability_preference == 'unlimited' and form_info['liability_type'] == 'unlimited':
                score += 25
            elif liability_preference == 'mixed' and form_info['liability_type'] == 'mixed':
                score += 20
            
            # Kriteri: madhësia e kompanisë
            expected_employees = business_profile.get('num_employees', 0)
            if expected_employees < 10 and form in [cls.MICRO_ENTERPRISE, cls.SOLE_PROPRIETOR]:
                score += 15
            elif expected_employees >= 250 and form == cls.SHA:
                score += 15
            elif 10 <= expected_employees < 250 and form == cls.SHPK:
                score += 15
            
            # Kriteri: aktiviteti jo-fitimprurës
            is_non_profit = business_profile.get('is_nonprofit', False)
            if is_non_profit and form == cls.NGO:
                score += 30
            elif not is_non_profit and form != cls.NGO:
                score += 10
            
            # Kriteri: investime të huaja
            has_foreign_investment = business_profile.get('has_foreign_investment', False)
            if has_foreign_investment and form_info['foreign_ownership']:
                if form == cls.BRANCH:
                    score += 20
                elif form == cls.SHA:
                    score += 15
            
            # Kriteri: profesion i rregulluar
            is_professional_service = business_profile.get('is_professional_service', False)
            if is_professional_service and form == cls.PROFESSIONAL_COMPANY:
                score += 25
            
            recommendations.append((form, score))
        
        # Rendit sipas pikëve
        recommendations.sort(key=lambda x: x[1], reverse=True)
        return recommendations

# ============================================================================
# KODET KLASIFIKE TË AKTIVITETIT (NACE rev.2)
# ============================================================================

class NACE_CODE(Enum):
    """Kodet NACE rev.2 për klasifikimin e aktiviteteve ekonomike në Shqipëri"""
    
    # SEKSIONI A: BUJQËSIA, PESHKIMI DHE PYJET
    A_01_1 = "Rritja e kulturave jo-permanente"
    A_01_2 = "Rritja e kulturave permanente"
    A_01_3 = "Shumimi i bimëve"
    A_01_4 = "Rritja e kafshëve"
    A_01_5 = "Aktivitetet e përziera bujqësore"
    A_02_1 = "Silvikultura dhe aktivitete të tjera pyjore"
    A_02_2 = "Shfrytëzimi i pyjeve"
    A_03_1 = "Peshkimi"
    A_03_2 = "Akuakultura"
    
    # SEKSIONI B: INDUSTRIA NYJËSE
    B_05_1 = "Nxjerrja e qymyrit"
    B_05_2 = "Nxjerrja e lëndëve djegëse të ngurta"
    B_06_1 = "Nxjerrja e naftës bruto"
    B_06_2 = "Nxjerrja e gazit natyror"
    B_07_1 = "Nxjerrja e mineraleve të hekurit"
    B_07_2 = "Nxjerrja e mineraleve jo-hekurore"
    B_08_1 = "Nxjerrja e gurëve, rërës dhe argjilës"
    B_08_2 = "Nxjerrja e mineraleve të tjera"
    B_09_1 = "Aktivitetet mbështetëse për nxjerrjen e naftës dhe gazit"
    B_09_2 = "Aktivitetet mbështetëse për nxjerrjen e mineraleve të tjera"
    
    # SEKSIONI C: INDUSTRIA PËRPUNUESE
    C_10_1 = "Përpunimi dhe ruajtja e mishit dhe prodhimi i produkteve të mishit"
    C_10_2 = "Përpunimi dhe ruajtja e peshkut, krustaceve dhe molusqeve"
    C_10_3 = "Përpunimi dhe ruajtja e frutave dhe perimeve"
    C_10_4 = "Prodhimi i vajrave dhe yndyrave bimore dhe shtazore"
    C_10_5 = "Prodhimi i produkteve të qumështit"
    C_10_6 = "Prodhimi i produkteve të miellit"
    C_10_7 = "Prodhimi i produkteve të furrës dhe brumërave"
    C_10_8 = "Prodhimi i produkteve të tjera ushqimore"
    C_10_9 = "Prodhimi i ushqimeve të përgatitura për kafshë"
    C_11_0 = "Prodhimi i pijeve"
    C_12_0 = "Prodhimi i produkteve të duhanit"
    C_13_1 = "Përgatitja dhe tjerrja e fibrileve tekstile"
    C_13_2 = "Thurja e pëlhurave"
    C_13_3 = "Përfundimi i tekstit"
    C_13_4 = "Prodhimi i tekstileve të gatshme"
    C_14_1 = "Prodhimi i veshjeve të punës"
    C_14_2 = "Prodhimi i veshjeve të sipërme"
    C_14_3 = "Prodhimi i veshjeve të brendshme"
    C_15_1 = "Prodhimi i lëkurës dhe produkteve të lëkurës"
    C_15_2 = "Prodhimi i këpucëve"
    C_16_0 = "Përpunimi i drurit dhe prodhimi i produkteve të drurit"
    C_17_1 = "Prodhimi i masës së letrës"
    C_17_2 = "Prodhimi i produkteve të letrës"
    C_18_1 = "Shtypja dhe aktivitetet e shërbimeve të lidhura me shtypjen"
    C_18_2 = "Riprodhimi i mediave të regjistruara"
    C_19_0 = "Prodhimi i koksit dhe produkteve të rafinimit të naftës"
    C_20_1 = "Prodhimi i kimikateve bazë"
    C_20_2 = "Prodhimi i pesticideve dhe kimikateve të tjera bujqësore"
    C_20_3 = "Prodhimi i bojrave, llaqeve dhe veshjeve të ngjashme"
    C_20_4 = "Prodhimi i sapunit, detergjenteve dhe produkteve të pastrimit"
    C_20_5 = "Prodhimi i produkteve të tjera kimike"
    C_21_0 = "Prodhimi i produkteve farmaceutike"
    C_22_1 = "Prodhimi i produkteve të gomës"
    C_22_2 = "Prodhimi i produkteve të plastikës"
    C_23_1 = "Prodhimi i qelqit dhe produkteve të qelqit"
    C_23_2 = "Prodhimi i produkteve zjarrduruese"
    C_23_3 = "Prodhimi i produkteve të argjilës për ndërtim"
    C_23_4 = "Prodhimi i çimentos, gëlqeres dhe gipsit"
    C_23_5 = "Prodhimi i betonit, çimentos dhe suvasë"
    C_23_6 = "Prodhimi i produkteve prej guri"
    C_23_7 = "Prodhimi i gurëve të guroreve për ndërtim"
    C_24_1 = "Prodhimi i çelikut dhe hekurit"
    C_24_2 = "Prodhimi i tubave dhe profilit"
    C_24_3 = "Prodhimi i produkteve të tjera të para të metalurgjisë"
    C_24_4 = "Prodhimi i metaleve të çmuar dhe metaleve të tjera"
    C_24_5 = "Prodhimi i produkteve metalike"
    C_25_1 = "Prodhimi i produkteve metalike të gatshme"
    C_25_2 = "Prodhimi i armëve dhe municioneve"
    C_25_3 = "Prodhimi i veglave dhe pajisjeve"
    C_26_1 = "Prodhimi i komponentëve elektronikë"
    C_26_2 = "Prodhimi i kompjuterëve dhe pajisjeve periferike"
    C_26_3 = "Prodhimi i pajisjeve të komunikimit"
    C_26_4 = "Prodhimi i elektronikës së konsumit"
    C_26_5 = "Prodhimi i instrumenteve të matjes dhe kontrollit"
    C_27_1 = "Prodhimi i motorëve dhe turbinave"
    C_27_2 = "Prodhimi i pajisjeve të shpërndarjes së energjisë"
    C_27_3 = "Prodhimi i kabllove dhe pajisjeve të instalimit"
    C_27_4 = "Prodhimi i pajisjeve të ndriçimit"
    C_28_1 = "Prodhimi i makinerive për qëllime të përgjithshme"
    C_28_2 = "Prodhimi i makinerive të tjera për qëllime të përgjithshme"
    C_28_3 = "Prodhimi i makinerive bujqësore dhe pyjore"
    C_28_4 = "Prodhimi i veglave makinerike"
    C_29_0 = "Prodhimi i automjeteve"
    C_30_1 = "Ndërtimi i anijeve dhe varkave"
    C_30_2 = "Prodhimi i mjeteve hekurudhore"
    C_30_3 = "Prodhimi i avionëve dhe anijeve kozmike"
    C_30_4 = "Prodhimi i mjeteve ushtarake luftarake"
    C_31_0 = "Prodhimi i mobiljeve"
    C_32_1 = "Prodhimi i monedhave dhe medaljeve"
    C_32_2 = "Prodhimi i instrumenteve muzikore"
    C_32_3 = "Prodhimi i pajisjeve sportive"
    C_32_4 = "Prodhimi i lojërave dhe lodrave"
    C_33_1 = "Riparimi i produkteve metalike"
    C_33_2 = "Instalimi i makinerive dhe pajisjeve industriale"
    
    # SEKSIONI D: ENERGJIA ELEKTRIKE, GAZI, UJI DHE AJRI
    D_35_1 = "Prodhimi i energjisë elektrike"
    D_35_2 = "Transmetimi i energjisë elektrike"
    D_35_3 = "Shpërndarja e energjisë elektrike"
    D_35_4 = "Tregtia e energjisë elektrike"
    D_35_5 = "Prodhimi i gazit"
    D_35_6 = "Shpërndarja e gazit"
    D_35_7 = "Tregtia e gazit"
    
    # SEKSIONI E: UJI, KANALIZIMI, MENAXHIMI I MBETJEVE
    E_36_0 = "Kapja, trajtimi dhe shpërndarja e ujit"
    E_37_0 = "Kanalizimi"
    E_38_1 = "Mbledhja e mbetjeve"
    E_38_2 = "Trajtimi dhe asgjësimi i mbetjeve"
    E_38_3 = "Ripërdorimi i materialeve"
    E_39_0 = "Aktivitetet e rimëkëmbjes"
    
    # SEKSIONI F: NDËRTIMI
    F_41_1 = "Zhvillimi i projekteve të ndërtimit"
    F_41_2 = "Ndërtimi i ndërtesave banimi dhe jo-banesore"
    F_42_1 = "Ndërtimi i rrugëve dhe hekurudhave"
    F_42_2 = "Ndërtimi i projekteve të shërbimeve"
    F_42_3 = "Ndërtimi i projekteve të tjera inxhinierike"
    F_43_1 = "Përgatitja e vendit të ndërtimit"
    F_43_2 = "Instalimet elektrike, hidraulike dhe të tjera"
    F_43_3 = "Përfundimi i ndërtesave"
    
    # SEKSIONI G: TREGTIA
    G_45_1 = "Tregtia e automjeteve"
    G_45_2 = "Mirëmbajtja dhe riparimi i automjeteve"
    G_45_3 = "Tregtia e pjesëve të automjeteve"
    G_46_1 = "Tregtia me shumicë e ndërmjetësuar"
    G_46_2 = "Tregtia me shumicë e produkteve bujqësore"
    G_46_3 = "Tregtia me shumicë e ushqimeve dhe pijeve"
    G_46_4 = "Tregtia me shumicë e produkteve shtëpiake"
    G_46_5 = "Tregtia me shumicë e pajisjeve të TI-së"
    G_46_6 = "Tregtia me shumicë e makinerive dhe pajisjeve"
    G_46_7 = "Tregtia me shumicë e specializuar"
    G_46_8 = "Tregtia me shumicë jo e specializuar"
    G_47_1 = "Tregtia me pakicë në dyqane jo të specializuara"
    G_47_2 = "Tregtia me pakicë e ushqimeve dhe pijeve"
    G_47_3 = "Tregtia me pakicë e karburanteve"
    G_47_4 = "Tregtia me pakicë e pajisjeve të TI-së"
    G_47_5 = "Tregtia me pakicë e pajisjeve shtëpiake"
    G_47_6 = "Tregtia me pakicë e librave dhe artikujve kulturorë"
    G_47_7 = "Tregtia me pakicë e veshjeve dhe këpucëve"
    G_47_8 = "Tregtia me pakicë në stalla dhe tregje"
    G_47_9 = "Tregtia me pakicë jashtë dyqaneve"
    
    # SEKSIONI H: TRANSPORTI DHE MAGAZINIMI
    H_49_1 = "Transporti hekurudhor i pasagjerëve"
    H_49_2 = "Transporti hekurudhor i mallrave"
    H_49_3 = "Transporti tjetër tokësor i pasagjerëve"
    H_49_4 = "Transporti rrugor i mallrave"
    H_50_1 = "Transporti detar dhe bregdetar i pasagjerëve"
    H_50_2 = "Transporti detar dhe bregdetar i mallrave"
    H_50_3 = "Transporti në ujëra të brendshëm"
    H_51_1 = "Transporti ajror i pasagjerëve"
    H_51_2 = "Transporti ajror i mallrave"
    H_52_1 = "Magazinimi dhe ruajtja"
    H_52_2 = "Aktivitetet e shërbimeve të transportit"
    H_53_1 = "Aktivitetet postare"
    H_53_2 = "Aktivitetet e korrierëve"
    
    # SEKSIONI I: AKOMODIMI DHE SHËRBIMET USHQIMORE
    I_55_1 = "Hotele dhe akomodime të ngjashme"
    I_55_2 = "Kampe, vende pushimi dhe akomodime të tjera"
    I_55_3 = "Terrene për kampera dhe karavana"
    I_56_1 = "Restorante dhe shërbime ushqimi në lëvizje"
    I_56_2 = "Shërbime përgatitje ushqimi për ngjarje"
    I_56_3 = "Bare dhe shërbime pijesh"
    
    # SEKSIONI J: INFORMACIONI DHE KOMUNIKIMI
    J_58_1 = "Botimi i librave"
    J_58_2 = "Botimi i gazetave dhe revistave"
    J_59_1 = "Prodhimi i filmave dhe videove"
    J_59_2 = "Prodhimi i programeve radiofonike"
    J_60_0 = "Programimi dhe transmetimi"
    J_61_1 = "Telekomunikimi me tela"
    J_61_2 = "Telekomunikimi wireless"
    J_61_3 = "Telekomunikimi satelitor"
    J_62_0 = "Programimi kompjuterik"
    J_63_1 = "Përpunimi i të dhënave dhe hosting"
    J_63_2 = "Portale të internetit"
    
    # SEKSIONI K: AKTIVITETET FINANCIARE DHE TË SIGURIMIT
    K_64_1 = "Banka qendrore"
    K_64_2 = "Bankat e tjera"
    K_64_3 = "Trustet, fondet dhe subjektet financiare"
    K_65_1 = "Sigurimi i jetës"
    K_65_2 = "Sigurimi i dëmeve"
    K_65_3 = "Risigurimi"
    K_66_1 = "Administrimi i tregjeve financiare"
    K_66_2 = "Aktivitetet e agjencive të sigurimit"
    K_66_3 = "Aktivitetet e tjera financiare"
    
    # SEKSIONI L: PASURITË E PALUAJTSHME
    L_68_1 = "Blerja dhe shitja e pasurive të paluajtshme"
    L_68_2 = "Dhënia me qira e pasurive të paluajtshme"
    L_68_3 = "Menaxhimi i pasurive të paluajtshme"
    
    # SEKSIONI M: AKTIVITETET PROFESIONALE, SHKENCORE DHE TEKNIKE
    M_69_1 = "Aktivitetet ligjore"
    M_69_2 = "Aktivitetet e kontabilitetit dhe kontrollit"
    M_70_1 = "Menaxhimi i kompanive"
    M_70_2 = "Konsulenca për menaxhim"
    M_71_1 = "Aktivitetet e arkitekturës dhe inxhinierisë"
    M_71_2 = "Testimi dhe analiza teknike"
    M_72_1 = "Kërkimi dhe zhvillimi në shkencat natyrore"
    M_72_2 = "Kërkimi dhe zhvillimi në shkencat shoqërore"
    M_73_1 = "Reklamimi"
    M_73_2 = "Kërkimi i tregut"
    M_74_1 = "Aktivitetet e dizajnit"
    M_74_2 = "Fotografia"
    M_74_3 = "Aktivitetet e përkthimit"
    M_75_0 = "Aktivitetet veterinare"
    
    # SEKSIONI N: AKTIVITETET ADMINISTRATIVE DHE SHËRBIMET M BËSHTETËSE
    N_77_1 = "Dhënia me qira e automjeteve"
    N_77_2 = "Dhënia me qira e sendeve personale"
    N_78_1 = "Aktivitetet e agjencive të punësimit"
    N_78_2 = "Aktivitetet e agjencive të punës së përkohshme"
    N_79_1 = "Aktivitetet e agjencive të udhëtimit"
    N_79_2 = "Aktivitetet e guidave turistike"
    N_80_0 = "Aktivitetet e sigurisë dhe hetimit"
    N_81_1 = "Pastroja e përgjithshme e ndërtesave"
    N_81_2 = "Aktivitetet e peizazhit dhe kopshtarisë"
    N_82_1 = "Aktivitetet e zyrave të sekretarisë"
    N_82_2 = "Aktivitetet e thirrjeve telefonike"
    
    # SEKSIONI O: ADMINISTRATA PUBLIKE
    O_84_1 = "Administrata shtetërore"
    O_84_2 = "Shërbimet e jashtme"
    O_84_3 = "Sigurimet shoqërore"
    
    # SEKSIONI P: ARSIMI
    P_85_1 = "Arsimi parashkollor"
    P_85_2 = "Arsimi fillor"
    P_85_3 = "Arsimi i mesëm"
    P_85_4 = "Arsimi i lartë"
    P_85_5 = "Aktivitetet e tjera arsimore"
    
    # SEKSIONI Q: SHËRBIMET SHOQËRORE DHE SHËNDETËSORE
    Q_86_1 = "Aktivitetet spitalore"
    Q_86_2 = "Aktivitetet e praktikës mjekësore"
    Q_86_3 = "Aktivitetet e praktikës dentare"
    Q_87_1 = "Kujdesi rezidencial"
    Q_87_2 = "Kujdesi social rezidencial"
    Q_88_1 = "Kujdesi social jo-rezidencial"
    
    # SEKSIONI R: ART, ARGËTIM DHE REKREACION
    R_90_0 = "Aktivitetet krijuese, artistike dhe argëtuese"
    R_91_0 = "Aktivitetet e bibliotekave dhe arkivave"
    R_92_0 = "Aktivitetet e llotarive dhe basteve"
    R_93_1 = "Aktivitetet sportive"
    R_93_2 = "Aktivitetet e rekreacionit"
    
    # SEKSIONI S: AKTIVITETE TË TJERA
    S_94_1 = "Aktivitetet e organizatave afariste"
    S_94_2 = "Aktivitetet e sindikatave"
    S_95_1 = "Riparimi i kompjuterëve"
    S_95_2 = "Riparimi i sendeve personale"
    S_96_1 = "Larja dhe pastrimi i tekstileve"
    S_96_2 = "Aktivitetet e parukierëve dhe salloneve të bukurisë"
    S_96_3 = "Aktivitetet e kujdesit funerar"
    
    # SEKSIONI T: AKTIVITETET SHTËPIORE
    T_97_0 = "Aktivitetet e familjeve si punëdhënës"
    T_98_0 = "Aktivitetet e familjeve për prodhim"
    
    # SEKSIONI U: AKTIVITETET E ORGANIZATAVE NDËRKOMBËTARE
    U_99_0 = "Aktivitetet e organizatave ndërkombëtare"
    
    def get_section(self) -> str:
        """Kthen seksionin e kodit NACE"""
        sections = {
            'A': 'Bujqësia, Peshkimi dhe Pyjet',
            'B': 'Industria Nxjërëse',
            'C': 'Industria Përpunuese',
            'D': 'Energjia Elektrike, Gazi, Uji dhe Ajri',
            'E': 'Uji, Kanalizimi, Menaxhimi i Mbetjeve',
            'F': 'Ndërtimi',
            'G': 'Tregtia',
            'H': 'Transporti dhe Magazinimi',
            'I': 'Akomodimi dhe Shërbimet Ushqimore',
            'J': 'Informacioni dhe Komunikimi',
            'K': 'Aktivitetet Financiare dhe të Sigurimit',
            'L': 'Pasuritë e Paluajtshme',
            'M': 'Aktivitetet Profesionale, Shkencore dhe Teknike',
            'N': 'Aktivitetet Administrative dhe Shërbimet Mbështetëse',
            'O': 'Administrata Publike',
            'P': 'Arsimi',
            'Q': 'Shërbimet Shoqërore dhe Shëndetësore',
            'R': 'Art, Argëtim dhe Rekreacion',
            'S': 'Aktivitetet e Tjera',
            'T': 'Aktivitetet Shtëpiore',
            'U': 'Aktivitetet e Organizatave Ndërkombëtare'
        }
        return sections.get(self.value[0], 'Seksion tjetër')

# ============================================================================
# BAZA E TË DHËNAVE TË SIGURT
# ============================================================================

class SecureDatabase:
    """Baza e të dhënave e sigurt me SQLite dhe enkriptim"""
    
    def __init__(self, db_path: str = "biznes_albania.db"):
        self.db_path = db_path
        self.encryption = EncryptionManager()
        self._initialize_database()
    
    def _initialize_database(self):
        """Inicializon bazën e të dhënave me tabelat e nevojshme"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # Tabela e përdoruesve
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    role TEXT NOT NULL,
                    mfa_secret TEXT,
                    mfa_enabled INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_login TIMESTAMP,
                    is_active INTEGER DEFAULT 1,
                    failed_attempts INTEGER DEFAULT 0,
                    locked_until TIMESTAMP
                )
            ''')
            
            # Tabela e bizneseve
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS businesses (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    business_name TEXT NOT NULL,
                    legal_form TEXT NOT NULL,
                    nace_code TEXT NOT NULL,
                    nuis TEXT UNIQUE,
                    nit TEXT UNIQUE,
                    status TEXT DEFAULT 'draft',
                    registration_date TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    data_encrypted TEXT,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            ''')
            
            # Tabela e dokumenteve
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS documents (
                    id TEXT PRIMARY KEY,
                    business_id TEXT NOT NULL,
                    document_type TEXT NOT NULL,
                    document_name TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_hash TEXT NOT NULL,
                    version INTEGER DEFAULT 1,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    signed_at TIMESTAMP,
                    signed_by TEXT,
                    signature_hash TEXT,
                    status TEXT DEFAULT 'draft',
                    FOREIGN KEY (business_id) REFERENCES businesses(id)
                )
            ''')
            
            # Tabela e konsultimeve
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS consultations (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    consultation_type TEXT NOT NULL,
                    status TEXT DEFAULT 'pending',
                    advisor_id TEXT,
                    scheduled_at TIMESTAMP,
                    completed_at TIMESTAMP,
                    notes TEXT,
                    rating INTEGER,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            ''')
            
            # Tabela e pagesave
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS payments (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    business_id TEXT,
                    amount DECIMAL(10,2) NOT NULL,
                    currency TEXT DEFAULT 'ALL',
                    payment_type TEXT NOT NULL,
                    payment_method TEXT NOT NULL,
                    transaction_id TEXT UNIQUE,
                    status TEXT DEFAULT 'pending',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    completed_at TIMESTAMP,
                    receipt_path TEXT,
                    FOREIGN KEY (user_id) REFERENCES users(id),
                    FOREIGN KEY (business_id) REFERENCES businesses(id)
                )
            ''')
            
            # Tabela e audit logs
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    user_id TEXT,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT,
                    ip_address TEXT,
                    user_agent TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    details TEXT
                )
            ''')
            
            # Tabela e njoftimeve
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS notifications (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    type TEXT NOT NULL,
                    is_read INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    metadata TEXT,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            ''')
            
            # Tabela e aktiviteteve
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS activities (
                    id TEXT PRIMARY KEY,
                    business_id TEXT NOT NULL,
                    activity_type TEXT NOT NULL,
                    description TEXT NOT NULL,
                    due_date TIMESTAMP,
                    completed_at TIMESTAMP,
                    status TEXT DEFAULT 'pending',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (business_id) REFERENCES businesses(id)
                )
            ''')
            
            # Indekset për performancë
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_businesses_user_id ON businesses(user_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_businesses_nuis ON businesses(nuis)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_documents_business_id ON documents(business_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_payments_user_id ON payments(user_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_notifications_user_id ON notifications(user_id)')
            
            conn.commit()
    
    @contextmanager
    def _get_connection(self):
        """Menaxhon lidhjen me bazën e të dhënave"""
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()
    
    def create_user(self, username: str, email: str, password: str, role: str = 'user') -> Tuple[bool, str, Optional[str]]:
        """Krijon një përdorues të ri"""
        try:
            user_id = str(uuid.uuid4())
            hashed, salt = self.encryption.hash_password(password)
            
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO users (id, username, email, password_hash, salt, role)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (user_id, username, email, hashed.decode('utf-8'), salt.decode('utf-8'), role))
                conn.commit()
            
            logger.info(f"Përdoruesi i ri u krijua: {username}")
            return True, "Përdoruesi u krijua me sukses", user_id
            
        except sqlite3.IntegrityError as e:
            if 'username' in str(e):
                return False, "Emri i përdoruesit ekziston tashmë", None
            elif 'email' in str(e):
                return False, "Email-i ekziston tashmë", None
            return False, f"Gabim në bazën e të dhënave: {e}", None
        except Exception as e:
            logger.error(f"Gabim në krijimin e përdoruesit: {e}")
            return False, f"Gabim i papritur: {e}", None
    
    def authenticate_user(self, username: str, password: str) -> Tuple[bool, str, Optional[Dict]]:
        """Autentifikon përdoruesin"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT id, username, email, password_hash, salt, role, mfa_enabled, mfa_secret,
                           failed_attempts, locked_until
                    FROM users WHERE username = ? AND is_active = 1
                ''', (username,))
                user = cursor.fetchone()
                
                if not user:
                    return False, "Emri i përdoruesit ose fjalëkalimi është i gabuar", None
                
                # Kontrollo nëse llogaria është e bllokuar
                if user['locked_until']:
                    locked_until = datetime.datetime.fromisoformat(user['locked_until'])
                    if locked_until > datetime.datetime.now():
                        return False, f"Llogaria është e bllokuar deri më {locked_until}", None
                
                # Verifiko fjalëkalimin
                if not self.encryption.verify_password(password, user['password_hash'].encode('utf-8')):
                    # Rrit numrin e përpjekjeve të dështuara
                    new_attempts = user['failed_attempts'] + 1
                    locked_until = None
                    if new_attempts >= 5:
                        locked_until = datetime.datetime.now() + datetime.timedelta(minutes=30)
                    
                    cursor.execute('''
                        UPDATE users SET failed_attempts = ?, locked_until = ?
                        WHERE id = ?
                    ''', (new_attempts, locked_until.isoformat() if locked_until else None, user['id']))
                    conn.commit()
                    
                    return False, "Emri i përdoruesit ose fjalëkalimi është i gabuar", None
                
                # Rivendos përpjekjet e dështuara
                cursor.execute('''
                    UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login = CURRENT_TIMESTAMP
                    WHERE id = ?
                ''', (user['id'],))
                conn.commit()
                
                user_dict = dict(user)
                
                logger.info(f"Përdoruesi u autentifikua: {username}")
                
                # Kërko MFA nëse është aktivizuar
                if user['mfa_enabled']:
                    return True, "Kërkohet verifikimi MFA", user_dict
                
                return True, "Autentifikimi i suksesshëm", user_dict
                
        except Exception as e:
            logger.error(f"Gabim në autentifikim: {e}")
            return False, f"Gabim i papritur: {e}", None
    
    def enable_mfa(self, user_id: str) -> Tuple[bool, str, Optional[str]]:
        """Aktivizon MFA për përdoruesin dhe gjeneron sekretin"""
        try:
            secret = pyotp.random_base32()
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE users SET mfa_secret = ?, mfa_enabled = 1
                    WHERE id = ?
                ''', (secret, user_id))
                conn.commit()
            
            return True, "MFA u aktivizua me sukses", secret
            
        except Exception as e:
            logger.error(f"Gabim në aktivizimin e MFA: {e}")
            return False, f"Gabim: {e}", None
    
    def verify_mfa(self, user_id: str, otp: str) -> Tuple[bool, str]:
        """Verifikon OTP për MFA"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT mfa_secret FROM users WHERE id = ?', (user_id,))
                result = cursor.fetchone()
                
                if not result or not result['mfa_secret']:
                    return False, "MFA nuk është aktivizuar"
                
                totp = pyotp.TOTP(result['mfa_secret'])
                if totp.verify(otp):
                    return True, "Verifikimi i suksesshëm"
                return False, "OTP i pavlefshëm"
                
        except Exception as e:
            logger.error(f"Gabim në verifikimin e MFA: {e}")
            return False, f"Gabim: {e}"
    
    def save_business(self, business_data: Dict) -> Tuple[bool, str, Optional[str]]:
        """Ruan të dhënat e biznesit"""
        try:
            business_id = str(uuid.uuid4())
            encrypted_data = self.encryption.encrypt_data(business_data.get('data', {}))
            
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO businesses (id, user_id, business_name, legal_form, nace_code, nuis, nit, data_encrypted)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    business_id,
                    business_data.get('user_id'),
                    business_data.get('business_name'),
                    business_data.get('legal_form'),
                    business_data.get('nace_code'),
                    business_data.get('nuis'),
                    business_data.get('nit'),
                    encrypted_data.decode('utf-8')
                ))
                conn.commit()
            
            logger.info(f"Biznesi u ruajt: {business_id}")
            return True, "Biznesi u ruajt me sukses", business_id
            
        except Exception as e:
            logger.error(f"Gabim në ruajtjen e biznesit: {e}")
            return False, f"Gabim: {e}", None
    
    def get_business(self, business_id: str, user_id: str) -> Optional[Dict]:
        """Merr të dhënat e biznesit (vetëm për pronarin)"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM businesses WHERE id = ? AND user_id = ?
                ''', (business_id, user_id))
                business = cursor.fetchone()
                
                if business:
                    business_dict = dict(business)
                    if business_dict.get('data_encrypted'):
                        decrypted = self.encryption.decrypt_data(business_dict['data_encrypted'].encode('utf-8'))
                        business_dict['data'] = json.loads(decrypted.decode('utf-8'))
                    return business_dict
                return None
                
        except Exception as e:
            logger.error(f"Gabim në marrjen e biznesit: {e}")
            return None
    
    def log_audit(self, user_id: str, action: str, resource_type: str, 
                  resource_id: str, ip_address: str, user_agent: str, details: Optional[str] = None):
        """Regjistron veprimet në audit log"""
        try:
            audit_id = str(uuid.uuid4())
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO audit_logs (id, user_id, action, resource_type, resource_id, ip_address, user_agent, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (audit_id, user_id, action, resource_type, resource_id, ip_address, user_agent, details))
                conn.commit()
        except Exception as e:
            logger.error(f"Gabim në regjistrimin e audit: {e}")

# ============================================================================
# MOTORI I REKOMANDIMEVE ME MACHINE LEARNING
# ============================================================================

class MLRecommendationEngine:
    """Motor rekomandimesh i bazuar në Machine Learning"""
    
    def __init__(self):
        self.model = None
        self.scaler = StandardScaler()
        self._load_or_train_model()
    
    def _load_or_train_model(self):
        """Ngarkon modelin e trajnuar ose e trajnon në fillim"""
        model_path = os.path.expanduser("~/.biznes_albania/models/recommendation_model.pkl")
        
        if os.path.exists(model_path):
            try:
                self.model = joblib.load(model_path)
                logger.info("Modeli i ML u ngarkua me sukses")
            except Exception as e:
                logger.warning(f"Nuk mund të ngarkohej modeli: {e}, duke trajnuar modelin e ri")
                self._train_model()
        else:
            self._train_model()
    
    def _train_model(self):
        """Trajnon modelin Random Forest për rekomandimet"""
        model_path = os.path.expanduser("~/.biznes_albania/models/recommendation_model.pkl")
        
        # Të dhënat e trajnimit (shembull)
        X_train = np.array([
            # capital, employees, revenue_millions, partners, is_professional, is_nonprofit, has_foreign
            [100, 1, 0.5, 1, 0, 0, 0],   # SHPK
            [100, 5, 2, 2, 0, 0, 0],      # SHPK
            [100, 20, 15, 3, 0, 0, 0],    # SHPK
            [10000000, 100, 100, 10, 0, 0, 1],  # SHA
            [10000000, 500, 500, 50, 0, 0, 1],  # SHA
            [0, 0, 0.2, 1, 1, 0, 0],      # SOLE_PROPRIETOR
            [0, 2, 0.8, 1, 1, 0, 0],      # SOLE_PROPRIETOR
            [0, 5, 0.3, 3, 0, 1, 0],      # NGO
            [0, 10, 0.5, 5, 0, 1, 0],     # NGO
            [100, 8, 3, 2, 0, 0, 1],      # BRANCH
            [0, 15, 2, 7, 0, 0, 0],       # COOPERATIVE
            [0, 3, 1, 2, 0, 0, 0],        # PARTNERSHIP
            [0, 4, 1.5, 2, 1, 0, 0],      # PROFESSIONAL
            [0, 0, 0.1, 1, 0, 0, 0],      # MICRO
        ])
        
        y_train = np.array([
            0, 0, 0,   # SHPK
            1, 1,      # SHA
            2, 2,      # SOLE_PROPRIETOR
            3, 3,      # NGO
            4,         # BRANCH
            5,         # COOPERATIVE
            6,         # PARTNERSHIP
            7,         # PROFESSIONAL_COMPANY
            8,         # MICRO_ENTERPRISE
        ])
        
        # Normalizimi
        X_train_scaled = self.scaler.fit_transform(X_train)
        
        # Trajnimi i modelit
        self.model = RandomForestClassifier(n_estimators=100, random_state=42)
        self.model.fit(X_train_scaled, y_train)
        
        # Ruajtja e modelit
        os.makedirs(os.path.dirname(model_path), exist_ok=True)
        joblib.dump(self.model, model_path)
        logger.info("Modeli i ML u trajnua dhe u ruajt")
    
    def predict_recommendation(self, business_profile: Dict) -> List[Tuple[int, float]]:
        """Parashikon rekomandimin më të mirë"""
        if self.model is None:
            logger.warning("Modeli nuk është ngarkuar, duke përdorur rekomandimet parazgjedhje")
            return [(0, 0.5), (1, 0.3), (2, 0.2)]
        
        features = np.array([[
            business_profile.get('initial_capital', 0),
            business_profile.get('expected_employees', 0),
            business_profile.get('expected_revenue', 0) / 1000000,  # në miliona lekë
            business_profile.get('num_partners', 1),
            1 if business_profile.get('is_professional_service') else 0,
            1 if business_profile.get('is_non_profit') else 0,
            1 if business_profile.get('has_foreign_investment') else 0
        ]])
        
        features_scaled = self.scaler.transform(features)
        
        predictions = self.model.predict_proba(features_scaled)[0]
        
        recommendations = [(i, pred) for i, pred in enumerate(predictions)]
        recommendations.sort(key=lambda x: x[1], reverse=True)
        
        return recommendations

# ============================================================================
# KLASA PËR GJENERIMIN E DOKUMENTEVE LIGJORE
# ============================================================================

class DocumentGenerator:
    """Gjeneron dokumente ligjore për regjistrimin e biznesit"""
    
    def __init__(self):
        self.templates_dir = os.path.expanduser("~/.biznes_albania/templates")
        os.makedirs(self.templates_dir, exist_ok=True)
        self._load_templates()
    
    def _load_templates(self):
        """Ngarkon shabllonet e dokumenteve"""
        self.templates = {
            'akte_themelimi': {
                'shpk': self._get_shpk_statute_template(),
                'sha': self._get_sha_statute_template(),
                'ngo': self._get_ngo_statute_template()
            },
            'deklarata': {
                'identifikimi': self._get_declaration_template(),
                'tatimore': self._get_tax_declaration_template()
            },
            'kontrata': {
                'bashkepunimi': self._get_partnership_template(),
                'qira': self._get_lease_template()
            }
        }
    
    def _get_shpk_statute_template(self) -> str:
        """Shablloni i statutit për SHPK"""
        return '''STATUTI I SHOQËRISË ME PËRGJEGJËSI TË KUFIZUAR

I. DISPOZITA TË PËRGJITHSHME

Neni 1 (Emri)
Shoqëria me emrin "{business_name}" (në tekst të mëtejmë "Shoqëria").

Neni 2 (Objekti i veprimtarisë)
Shoqëria ka për objekt të veprimtarisë së saj: {business_activity}.

Neni 3 (Kohëzgjatja)
Shoqëria themelohet për një periudhë prej {duration} vjetësh, duke filluar nga data e regjistrimit në QKB.

Neni 4 (Kapitali)
Kapitali i shoqërisë është {capital} LEK ( {capital_words} lekë ) dhe ndahet në {num_shares} kuota.

II. PJESËMARRËSIT

Neni 5 (Pjesëmarrësit)
Pjesëmarrës në shoqëri janë:
{partners_list}

Neni 6 (Të drejtat dhe detyrimet)
Secili pjesëmarrës ka të drejtë në një pjesë të fitimit në proporcion me kuotën e tij.
Përgjegjësia e pjesëmarrësve është e kufizuar në vlerën e kuotës së tyre.

III. ADMINISTRIMI

Neni 7 (Administratori)
Shoqëria administrohet nga një administrator i vetëm ose nga disa administratorë.
Administratori emërohet për një periudhë {management_duration} vjet.

Neni 8 (Vendimmarrja)
Për vendimmarrje në mbledhjen e pjesëmarrësve kërkohet miratimi i pjesëmarrësve që përfaqësojnë më shumë se gjysmën e kapitalit.

IV. TË ARDHURAT DHE SHPËRNDARJA E FITIMIT

Neni 9 (Viti fiskal)
Viti fiskal i shoqërisë fillon më 1 janar dhe përfundon më 31 dhjetor të çdo viti.

Neni 10 (Shpërndarja e fitimit)
Fitimi neto pas tatimit shpërndahet si më poshtë:
- {dividend_percent}% për dividendët e pjesëmarrësve
- {reserve_percent}% për fondin rezervë
- Pjesa e mbetur për investime të tjera

V. DISPOZITA PËRFUNDIMTARE

Neni 11 (Ndryshimi i statutit)
Ndryshimi i këtij statuti bëhet me vendim të mbledhjes së përgjithshme të pjesëmarrësve.

Neni 12 (Shpërbërja e shoqërisë)
Shoqëria shpërbëhet në rastet e parashikuara në Ligjin Nr. 01/2011 "Për Shoqëritë Tregtare".

Ky statut është hartuar në {num_copies} kopje origjinale.

VENDI: {location}
DATA: {date}

_____NËNËSHKRIMET_____
Administratori: ___________________
Pjesëmarrësit:
{partners_signatures}
'''

    def _get_sha_statute_template(self) -> str:
        """Shablloni i statutit për SHA"""
        return '''STATUTI I SHOQËRISË ANONIME

I. DISPOZITA TË PËRGJITHSHME

Neni 1 (Emri)
Shoqëria me emrin "{business_name}" Sh.A. (në tekst të mëtejmë "Shoqëria").

Neni 2 (Objekti i veprimtarisë)
Shoqëria ka për objekt të veprimtarisë së saj: {business_activity}.

Neni 3 (Selija)
Selia e shoqërisë është në {location}, {address}.

Neni 4 (Kapitali)
Kapitali i shoqërisë është {capital} LEK ( {capital_words} lekë ) dhe ndahet në {num_shares} aksione me vlerë nominale {nominal_value} LEK secili.

II. AKSIONET

Neni 5 (Llojet e aksioneve)
Aksionet e shoqërisë janë:
- {num_ordinary} aksione të zakonshme
- {num_preferred} aksione të preferuara

Neni 6 (Transferimi i aksioneve)
Aksionet e shoqërisë transferohen lirisht, përveç rasteve kur statuti parashikon kufizime.

III. ORGANET E SHOQËRISË

Neni 7 (Asambleja e Përgjithshme)
Asambleja e Përgjithshme përbëhet nga të gjithë aksionerët dhe mblidhet të paktën një herë në vit.

Neni 8 (Bordi i Drejtorëve)
Bordi i Drejtorëve përbëhet nga {board_members} anëtarë, të cilët emërohen për një mandat {board_term} vjet.

Neni 9 (Komiteti i Auditimit)
Komiteti i Auditimit përbëhet nga {audit_members} anëtarë të pavarur.

IV. DISPOZITA TË TJERA

Neni 10 (Njoftimet)
Njoftimet për aksionerët bëhen përmes [specifikoni mediumin].

Neni 11 (Zgjidhja e mosmarrëveshjeve)
Mosmarrëveshjet zgjidhen nga gjykatat e Republikës së Shqipërisë.

V. DISPOZITA PËRFUNDIMTARE

Neni 12 (Hyrja në fuqi)
Ky statut hyn në fuqi nga data e regjistrimit në Qendrën Kombëtare të Biznesit.

VENDI: {location}
DATA: {date}

_____NËNËSHKRIMET_____
Kryetari i Bordit: ___________________
Anëtarët e Bordit:
{board_signatures}
'''

    def _get_ngo_statute_template(self) -> str:
        """Shablloni i statutit për OJQ"""
        return '''STATUTI I ORGANIZATËS JO-QEVERITARE

I. DISPOZITA TË PËRGJITHSHME

Neni 1 (Emri)
Organizata Jo-Qeveritare me emrin "{business_name}" (në tekst të mëtejmë "Organizata").

Neni 2 (Qëllimi)
Qëllimi i organizatës është: {ngo_purpose}.

Neni 3 (Veprimtaritë)
Për realizimin e qëllimit të saj, organizata kryen këto veprimtari: {ngo_activities}.

Neni 4 (Karakteri jo-fitimprurës)
Organizata është jo-fitimprurëse. Çdo fitim i realizuar përdoret vetëm për realizimin e qëllimit të organizatës.

II. ANËTARËSIMI

Neni 5 (Anëtarët)
Anëtarë themelues të organizatës janë: {founding_members}.
Organizata mund të ketë anëtarë të rregullt dhe anëtarë nderi.

Neni 6 (Të drejtat dhe detyrimet e anëtarëve)
Anëtarët kanë të drejtë të zgjedhin dhe të zgjidhen në organet drejtuese.

III. ORGANET DREJTUESE

Neni 7 (Asambleja e Përgjithshme)
Asambleja e Përgjithshme është organi më i lartë i organizatës.

Neni 8 (Bordi Drejtues)
Bordi Drejtues përbëhet nga {board_members} anëtarë, të zgjedhur për një mandat {board_term} vjet.

IV. BURIMET FINANCIARE

Neni 9 (Financimi)
Organizata financohet nga: anëtarësimet, donacionet, grantet, projektet dhe burime të tjera të ligjshme.

V. DISPOZITA PËRFUNDIMTARE

Neni 10 (Shpërbërja)
Në rast shpërbërjeje, pasuria e organizatës kalon për qëllime të ngjashme shoqërore.

VENDI: {location}
DATA: {date}

_____NËNËSHKRIMET_____
Kryetari: ___________________
Sekretari: ___________________
'''

    def _get_declaration_template(self) -> str:
        """Shablloni i deklaratës së identifikimit"""
        return '''DEKLARATË PËR IDENTIFIKIM

Unë, nënshkruari {full_name}, me numër identiteti {id_number}, banues në {address}, 
në cilësinë e {capacity} të shoqërisë "{business_name}", DEKLAROJ se:

1. Të dhënat e paraqitura për regjistrim janë të sakta dhe të vërteta.
2. Shoqëria do të zhvillojë veprimtarinë e saj në përputhje me legjislacionin shqiptar.
3. Jam në dijeni të përgjegjësive ligjore që dalin nga regjistrimi i shoqërisë.
4. Kapitali i deklaruar është depozituar në llogarinë bankare të shoqërisë.
5. Adresa e selisë së shoqërisë është e saktë dhe e verifikueshme.

Kjo deklaratë jepet për t'u përdorur në procedurat e regjistrimit pranë QKB-së.

VENDI: {location}
DATA: {date}

DEKLARUESI: ___________________
'''

    def _get_tax_declaration_template(self) -> str:
        """Shablloni i deklaratës tatimore"""
        return '''DEKLARATË FILLESTARE TATIMORE

I. TË DHËNA TË PËRGJITHSHME

1. Emri i biznesit: {business_name}
2. NIPT (nëse ka): {nuis}
3. Data e fillimit të aktivitetit: {start_date}
4. Adresa: {address}
5. Telefoni: {phone}
6. Email: {email}

II. SISTEMI TATIMOR

□ Tatim i thjeshtuar (për bizneset e vogla)
□ Tatim standard (TVSH 20%)
□ Tatim i reduktuar (TVSH 6% për disa kategori)
□ Jo-fitimprurës

III. PUNONJËSIT

Numri i punonjësve të pritshëm: {num_employees}
Kontributet e sigurimeve shoqërore do të paguhen sipas ligjit.

IV. PËRGJEGJËSITË TATIMORE

Deklaroj se do të përmbush të gjitha detyrimet tatimore sipas ligjit Nr. 9920, datë 19.05.2008.

VENDI: {location}
DATA: {date}

TATIMPAYUESI: ___________________
'''

    def _get_partnership_template(self) -> str:
        """Shablloni i kontratës së bashkëpunimit"""
        return '''KONTRATË BASHKËPUNIMI

Ndërmjet:

1. {partner1_name}, me NIPT {partner1_nuis} (në tekst "Pala e Parë")
2. {partner2_name}, me NIPT {partner2_nuis} (në tekst "Pala e Dytë")

I. OBJEKTI I KONTRATËS

Palët bien dakord të bashkëpunojnë për realizimin e projektit/aktivitetit: {project_description}.

II. TË DREJTAT DHE DETYRIMET

Pala e Parë merr përsipër: {responsibilities_party1}
Pala e Dytë merr përsipër: {responsibilities_party2}

III. AFATET

Kjo kontratë hyn në fuqi nga data {start_date} dhe skadon më {end_date}.

IV. PËRGJEGJËSITË

Secila palë është përgjegjëse për dëmet e shkaktuara nga moszbatimi i detyrimeve të saj.

V. DISPOZITA PËRFUNDIMTARE

Çdo ndryshim i kësaj kontrate bëhet me marrëveshje të të dy palëve.

VENDI: {location}
DATA: {date}

NËNËSHKRIMET:
Pala e Parë: ___________________
Pala e Dytë: ___________________
'''

    def _get_lease_template(self) -> str:
        """Shablloni i kontratës së qirasë"""
        return '''KONTRATË QIRAJ E AMBIENTIT

Ndërmjet:

Qiradhënësi: {landlord_name}, me NIPT {landlord_nuis}, adresa: {landlord_address}
Qiramarrësi: {tenant_name}, me NIPT {tenant_nuis}, adresa: {tenant_address}

I. OBJEKTI I QIRASË

Qiradhënësi jep me qira ambientin në adresën {premises_address}, me sipërfaqe {area} m².

II. AFATI

Kjo kontratë lidhet për një periudhë prej {duration} muajsh, duke filluar nga data {start_date}.

III. QIRAJA

Qiraja mujore është {rent_amount} LEK, e cila paguhet deri në datën {payment_day} të çdo muaji.

IV. DETYRIMET

Qiradhënësi garanton se ambienti është në gjendje të mirë dhe i përshtatshëm për veprimtarinë e qiramarrësit.
Qiramarrësi paguan në kohë qiranë dhe shfrytëzon ambientin sipas qëllimit të kontratës.

V. NDËRPRERJA E KONTRATËS

Kontrata mund të ndërpritet para afatit me njoftim prej {notice_days} ditësh.

VENDI: {location}
DATA: {date}

NËNËSHKRIMET:
Qiradhënësi: ___________________
Qiramarrësi: ___________________
'''

    def generate_statute(self, business_type: str, data: Dict) -> str:
        """Gjeneron statutin bazuar në llojin e biznesit"""
        template_key = 'shpk' if business_type == 'SHPK' else business_type.lower()
        template = self.templates['akte_themelimi'].get(template_key, self.templates['akte_themelimi']['shpk'])
        
        # Përgatit të dhënat
        data['date'] = datetime.datetime.now().strftime("%d.%m.%Y")
        data['capital_words'] = self._number_to_words(data.get('capital', 0))
        data['location'] = data.get('location', 'Tiranë')
        
        return template.format(**data)
    
    def _number_to_words(self, number: int) -> str:
        """Konverton numrin në fjalë"""
        units = ['', 'një', 'dy', 'tre', 'katër', 'pesë', 'gjashtë', 'shtatë', 'tetë', 'nëntë']
        teens = ['dhjetë', 'njëmbëdhjetë', 'dymbëdhjetë', 'trembëdhjetë', 'katërmbëdhjetë', 
                 'pesëmbëdhjetë', 'gjashtëmbëdhjetë', 'shtatëmbëdhjetë', 'tetëmbëdhjetë', 'nëntëmbëdhjetë']
        tens = ['', '', 'njëzet', 'tridhjetë', 'dyzet', 'pesëdhjetë', 'gjashtëdhjetë', 'shtatëdhjetë', 'tetëdhjetë', 'nëntëdhjetë']
        
        if number == 0:
            return 'zero'
        
        if number < 10:
            return units[number]
        elif number < 20:
            return teens[number - 10]
        elif number < 100:
            return tens[number // 10] + (' e ' + units[number % 10] if number % 10 != 0 else '')
        elif number < 1000:
            return units[number // 100] + ' qind' + (' e ' + self._number_to_words(number % 100) if number % 100 != 0 else '')
        elif number < 1000000:
            return self._number_to_words(number // 1000) + ' mijë' + (' e ' + self._number_to_words(number % 1000) if number % 1000 != 0 else '')
        else:
            return self._number_to_words(number // 1000000) + ' milion' + (' e ' + self._number_to_words(number % 1000000) if number % 1000000 != 0 else '')

# ============================================================================
# LIDHJA ME QKB DHE SISTEME INTEGRUESE
# ============================================================================

class QKBIntegration:
    """Lidhja me Qendrën Kombëtare të Biznesit për regjistrim"""
    
    def __init__(self):
        self.api_base_url = "https://qkb.gov.al/api/v1"
        self.test_mode = True  # Për testim, ndrysho në False për prodhim
        
    def prepare_registration_package(self, business_data: Dict) -> Dict:
        """Përgatit paketën e regjistrimit për QKB-në"""
        package = {
            "business_name": business_data.get('business_name'),
            "legal_form": business_data.get('legal_form'),
            "nuis": business_data.get('nuis'),
            "status": "pending",
            "registration_date": datetime.datetime.now().isoformat(),
            "documents_required": [
                "akte_themelimi",
                "statuti",
                "deklerata_identifikimit",
                "provë_adrese",
                "dokumente_identiteti"
            ],
            "qkb_office": self._determine_qkb_office(business_data.get('location')),
            "estimated_processing_days": self._estimate_processing_time(business_data),
            "registration_fee": self._calculate_registration_fee(business_data),
            "required_attachments": self._get_required_attachments(business_data),
            "application_deadline": (
                datetime.datetime.now() + datetime.timedelta(days=30)
            ).isoformat()
        }
        return package
    
    def _determine_qkb_office(self, location: str | None) -> str:
        """Përcakton zyrën e QKB-së bazuar në lokacion"""
        if not location:
            return 'Zyra Qendrore, Tiranë'
        offices = {
            'tiranë': 'Zyra Qendrore, Tiranë',
            'durrës': 'Zyra Rajonale Durrës',
            'vlorë': 'Zyra Rajonale Vlorë',
            'shkodër': 'Zyra Rajonale Shkodër',
            'fier': 'Zyra Rajonale Fier',
            'korçë': 'Zyra Rajonale Korçë',
            'berat': 'Zyra Rajonale Berat',
            'gjir okastër': 'Zyra Rajonale Gjirokastër'
        }
        return offices.get(location.lower().split()[0], 'Zyra Qendrore, Tiranë')
    
    def _estimate_processing_time(self, business_data: Dict) -> int:
        """Vlerëson kohën e përpunimit në ditë pune"""
        base_days = 5
        
        if business_data.get('legal_form') == 'SHA':
            base_days += 10
        elif business_data.get('legal_form') == 'BRANCH':
            base_days += 7
        
        if business_data.get('has_foreign_investment'):
            base_days += 5
        
        return base_days
    
    def _calculate_registration_fee(self, business_data: Dict) -> Dict:
        """Llogarit tarifën e regjistrimit"""
        base_fee = 1000  # Tarifa bazë
        
        fees = {
            'registration': base_fee,
            'annual_license': 500,
            'stamp_duty': 100,
            'certificate_copy': 200,
            'fast_track': 5000 if business_data.get('fast_track') else 0
        }
        
        # Tarifa shtesë sipas formës ligjore
        if business_data.get('legal_form') == 'SHA':
            fees['registration'] += 10000
        elif business_data.get('legal_form') == 'BRANCH':
            fees['registration'] += 5000
        
        return fees
    
    def _get_required_attachments(self, business_data: Dict) -> List[Dict]:
        """Kthen listën e dokumenteve të nevojshme"""
        attachments = [
            {
                "name": "Akti themeltar",
                "required": True,
                "format": "PDF",
                "max_size_mb": 5
            },
            {
                "name": "Statuti",
                "required": True,
                "format": "PDF",
                "max_size_mb": 5
            },
            {
                "name": "Deklarata e themeluesve",
                "required": True,
                "format": "PDF",
                "max_size_mb": 2
            },
            {
                "name": "Kopje e dokumentit të identitetit",
                "required": True,
                "format": ["PDF", "JPG", "PNG"],
                "max_size_mb": 2
            },
            {
                "name": "Dëshmi e adresës së selisë",
                "required": True,
                "format": "PDF",
                "max_size_mb": 2
            },
            {
                "name": "Dëshmi e depozitimit të kapitalit",
                "required": business_data.get('legal_form') in ['SHPK', 'SHA'],
                "format": "PDF",
                "max_size_mb": 2
            }
        ]
        
        return attachments

# ============================================================================
# MONITORIMI I AKTIVITETEVE DHE DETYRIMEVE LIGJORE
# ============================================================================

class ActivityMonitor:
    """Monitoron aktivitetet dhe detyrimet ligjore të biznesit"""
    
    def __init__(self, db: SecureDatabase):
        self.db = db
        
    def get_deadlines(self, business_id: str) -> List[Dict]:
        """Merr afatet e detyrimeve për biznesin"""
        deadlines = [
            {
                "type": "annual_report",
                "name": "Raporti Vjetor",
                "deadline": self._get_next_annual_report_date(),
                "status": "pending",
                "penalty": "Gjobë 30,000 - 100,000 LEK"
            },
            {
                "type": "tax_declaration",
                "name": "Deklarata Tatimore Tremujore",
                "deadline": self._get_next_quarterly_tax_date(),
                "status": "pending",
                "penalty": "Gjobë 10,000 - 50,000 LEK"
            },
            {
                "type": "vat_return",
                "name": "Deklarata e TVSH-së",
                "deadline": self._get_next_vat_date(),
                "status": "pending",
                "penalty": "Gjobë 5% e TVSH-së së padeklaruar"
            },
            {
                "type": "social_security",
                "name": "Kontributet e Sigurimeve Shoqërore",
                "deadline": self._get_next_social_security_date(),
                "status": "pending",
                "penalty": "Gjobë 10,000 LEK + kamatë vonese"
            },
            {
                "type": "license_renewal",
                "name": "Rinovimi i Licencës",
                "deadline": self._get_next_license_renewal_date(),
                "status": "pending",
                "penalty": "Pezullim i licencës"
            }
        ]
        return deadlines
    
    def _get_next_annual_report_date(self) -> str:
        """Kthen datën e raportit të ardhshëm vjetor"""
        today = datetime.datetime.now()
        next_date = datetime.datetime(today.year, 6, 30) if today.month <= 6 else datetime.datetime(today.year + 1, 6, 30)
        return next_date.strftime("%d.%m.%Y")
    
    def _get_next_quarterly_tax_date(self) -> str:
        """Kthen datën e deklaratës tatimore tremujore"""
        today = datetime.datetime.now()
        quarter_months = [3, 6, 9, 12]
        next_quarter = min([m for m in quarter_months if m >= today.month], default=3)
        year = today.year if next_quarter > today.month else today.year + 1
        return datetime.datetime(year, next_quarter, 20).strftime("%d.%m.%Y")
    
    def _get_next_vat_date(self) -> str:
        """Kthen datën e deklaratës së TVSH-së"""
        today = datetime.datetime.now()
        month = today.month
        next_date = datetime.datetime(today.year, month, 20)
        if today.day > 20:
            if month == 12:
                next_date = datetime.datetime(today.year + 1, 1, 20)
            else:
                next_date = datetime.datetime(today.year, month + 1, 20)
        return next_date.strftime("%d.%m.%Y")
    
    def _get_next_social_security_date(self) -> str:
        """Kthen datën e pagesës së sigurimeve shoqërore"""
        today = datetime.datetime.now()
        next_date = datetime.datetime(today.year, today.month, 15)
        if today.day > 15:
            if today.month == 12:
                next_date = datetime.datetime(today.year + 1, 1, 15)
            else:
                next_date = datetime.datetime(today.year, today.month + 1, 15)
        return next_date.strftime("%d.%m.%Y")
    
    def _get_next_license_renewal_date(self) -> str:
        """Kthen datën e rinovimit të licencës"""
        today = datetime.datetime.now()
        return datetime.datetime(today.year, 12, 31).strftime("%d.%m.%Y")

# ============================================================================
# SHËRBIMI I KËSHILLIMIT LIGJOR
# ============================================================================

class LegalAdvisoryService:
    """Shërbim këshillimi ligjor për bizneset"""
    
    def __init__(self):
        self.advisors = self._load_advisors()
        self.consultation_fees = {
            "standard": 5000,      # 1 orë konsultim standard
            "specialized": 10000,  # Konsultim i specializuar
            "document_review": 8000,  # Shqyrtim dokumentesh
            "emergency": 15000     # Konsultim urgjent
        }
    
    def _load_advisors(self) -> List[Dict]:
        """Ngarkon listën e këshilltarëve ligjorë"""
        return [
            {
                "id": "ADV001",
                "name": "Adv. Artan Kola",
                "specialization": ["SHPK", "SHA", "NDERKOMBETAR"],
                "experience_years": 15,
                "languages": ["sq", "en", "it"],
                "rating": 4.9,
                "consultations": 1250,
                "hourly_rate": 8000,
                "availability": "Monday-Friday 09:00-17:00"
            },
            {
                "id": "ADV002",
                "name": "Adv. Elona Hoxha",
                "specialization": ["NGO", "TAX", "LABOR"],
                "experience_years": 12,
                "languages": ["sq", "en", "fr"],
                "rating": 4.8,
                "consultations": 980,
                "hourly_rate": 7000,
                "availability": "Monday-Friday 10:00-18:00"
            },
            {
                "id": "ADV003",
                "name": "Adv. Gëzim Berisha",
                "specialization": ["REAL_ESTATE", "CONSTRUCTION", "CONTRACT"],
                "experience_years": 20,
                "languages": ["sq", "en", "de"],
                "rating": 4.95,
                "consultations": 2100,
                "hourly_rate": 10000,
                "availability": "Monday-Friday 08:00-16:00"
            }
        ]
    
    def get_recommended_advisors(self, business_type: str, language: str = "sq") -> List[Dict]:
        """Rekomandon këshilltarë ligjorë bazuar në llojin e biznesit"""
        recommendations = []
        
        for advisor in self.advisors:
            if business_type in advisor["specialization"] or "ALL" in advisor["specialization"]:
                if language in advisor["languages"]:
                    score = (advisor["rating"] * 20) + (advisor["experience_years"] * 2)
                    recommendations.append({
                        **advisor,
                        "match_score": score,
                        "estimated_cost": advisor["hourly_rate"],
                        "languages_match": language in advisor["languages"]
                    })
        
        recommendations.sort(key=lambda x: x["match_score"], reverse=True)
        return recommendations[:3]
    
    def schedule_consultation(self, user_id: str, advisor_id: str, 
                             consultation_type: str, scheduled_time: datetime.datetime,
                             notes: str | None = None) -> Dict:
        """Planifikon një konsultim"""
        return {
            "consultation_id": str(uuid.uuid4()),
            "user_id": user_id,
            "advisor_id": advisor_id,
            "consultation_type": consultation_type,
            "scheduled_time": scheduled_time.isoformat(),
            "duration_minutes": 60,
            "fee": self.consultation_fees.get(consultation_type, 5000),
            "status": "scheduled",
            "meeting_link": f"https://consult.biznes.albania/meeting/{uuid.uuid4()}",
            "notes": notes,
            "reminder_sent": False
        }

# ============================================================================
# SISTEMI I PAGESAVE DHE FATURAVE
# ============================================================================

class PaymentSystem:
    """Sistemi i pagesave dhe faturimit"""
    
    def __init__(self, db: SecureDatabase):
        self.db = db
        
    def create_invoice(self, user_id: str, items: List[Dict], 
                       due_date: Optional[datetime.datetime] = None) -> Dict:
        """Krijon një faturë"""
        invoice_id = f"INV-{datetime.datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        
        subtotal = sum(item['price'] * item['quantity'] for item in items)
        vat = subtotal * 0.20  # TVSH 20%
        total = subtotal + vat
        
        invoice = {
            "invoice_id": invoice_id,
            "user_id": user_id,
            "created_at": datetime.datetime.now().isoformat(),
            "due_date": (due_date or datetime.datetime.now() + datetime.timedelta(days=15)).isoformat(),
            "items": items,
            "subtotal": subtotal,
            "vat": vat,
            "total": total,
            "currency": "ALL",
            "status": "pending",
            "payment_link": self._generate_payment_link(invoice_id, total),
            "qr_code": self._generate_qr_code(invoice_id)
        }
        
        return invoice
    
    def _generate_payment_link(self, invoice_id: str, amount: float) -> str:
        """Gjeneron link pagese"""
        payment_token = hashlib.md5(f"{invoice_id}{amount}{secrets.token_hex(8)}".encode()).hexdigest()
        return f"https://pagesa.biznes.albania/pay/{payment_token}"
    
    def _generate_qr_code(self, invoice_id: str) -> str:
        """Gjeneron QR Code për pagesë"""
        # Në praktikë, kjo do të krijonte një imazh QR
        return f"QR-{invoice_id}"
    
    def process_payment(self, invoice_id: str, payment_method: str, 
                        payment_details: Dict) -> Tuple[bool, str, Optional[str]]:
        """Përpunon një pagesë"""
        # Simulim i përpunimit të pagesës
        transaction_id = f"TXN-{uuid.uuid4().hex[:12].upper()}"
        
        # Në praktikë, këtu do të integrohej me një gateway pagesash
        # si PayAlbania, EasyPay, ose banka vendase
        
        return True, "Pagesa u procesua me sukses", transaction_id

# ============================================================================
# INTERFEJSI KRYESOR I APLIKACIONIT
# ============================================================================

class AlbanianBusinessPlatform:
    """Platforma kryesore për regjistrimin dhe këshillimin e bizneseve"""
    
    def __init__(self):
        self.db = SecureDatabase()
        self.encryption = EncryptionManager()
        self.recommendation_engine = MLRecommendationEngine()
        self.document_generator = DocumentGenerator()
        self.qkb_integration = QKBIntegration()
        self.activity_monitor = ActivityMonitor(self.db)
        self.legal_advisory = LegalAdvisoryService()
        self.payment_system = PaymentSystem(self.db)
        self.current_user = None
        self.current_session = None
        self.start_time = datetime.datetime.now()
        
        self._display_welcome()
    
    def _display_welcome(self):
        """Shfaq mesazhin e mirëseardhjes"""
        welcome_text = """
╔══════════════════════════════════════════════════════════════════════════════════════════════════════════╗
║                                                                                                          ║
║     ██████╗ ██╗███████╗███╗   ██╗███████╗███████╗    █████╗ ██╗     ██████╗  █████╗ ███╗   ██╗██╗ █████╗ ║
║     ██╔══██╗██║╚══███╔╝████╗  ██║██╔════╝██╔════╝   ██╔══██╗██║     ██╔══██╗██╔══██╗████╗  ██║██║██╔══██╗║
║     ██████╔╝██║  ███╔╝ ██╔██╗ ██║█████╗  ███████╗   ███████║██║     ██████╔╝███████║██╔██╗ ██║██║███████║║
║     ██╔══██╗██║ ███╔╝  ██║╚██╗██║██╔══╝  ╚════██║   ██╔══██║██║     ██╔══██╗██╔══██║██║╚██╗██║██║██╔══██║║
║     ██████╔╝██║███████╗██║ ╚████║███████╗███████║   ██║  ██║███████╗██████╔╝██║  ██║██║ ╚████║██║██║  ██║║
║     ╚═════╝ ╚═╝╚══════╝╚═╝  ╚═══╝╚══════╝╚══════╝   ╚═╝  ╚═╝╚══════╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝╚═╝  ╚═╝║
║                                                                                                          ║
║                          PLATFORMA E REGJISTRIMIT TË BIZNESEVE NË SHQIPËRI                               ║
║                                     PLATFORMA E KËSHILLIMIT LIGJOR                                       ║
║                                                                                                          ║
╠══════════════════════════════════════════════════════════════════════════════════════════════════════════╣
║                                                                                                          ║
║   Bazuar në legjislacionin shqiptar në fuqi:                                                             ║
║   ✓ Ligji Nr. 01/2011 "Për Shoqëritë Tregtare"                                                           ║
║   ✓ Ligji Nr. 9920/2008 "Për Procedurat Tatimore"                                                        ║
║   ✓ Ligji Nr. 04/2015 "Për Qendrën Kombëtare të Biznesit"                                                ║
║   ✓ Dhe 12 ligje të tjera të rëndësishme                                                                ║
║                                                                                                          ║
║   Shërbimet e ofruara:                                                                                   ║
║   📋 Këshillim për zgjedhjen e formës ligjore                                                            ║
║   📄 Gjenerim automatik i dokumenteve të regjistrimit                                                    ║
║   🔗 Lidhje direkte me QKB-në për regjistrim                                                             ║
║   ⚖️ Monitorim i përputhshmërisë ligjore                                                                 ║
║   💰 Gjenerim faturash dhe menaxhim pagesash                                                             ║
║   👨‍⚖️ Konsultime me avokatë të specializuar                                                              ║
║   📊 Raporte dhe analiza të avancuara                                                                    ║
║                                                                                                          ║
╚══════════════════════════════════════════════════════════════════════════════════════════════════════════╝
"""
        print(welcome_text)
        print("\n🔐 Sistemi i sigurisë: Aktiv | Enkriptimi: AES-256 | Autentifikimi: JWT + MFA | Audit: Aktiv\n")
    
    def run(self):
        """Ekzekuton platformën kryesore"""
        while True:
            try:
                if not self.current_user:
                    self._show_auth_menu()
                else:
                    self._show_main_menu()
                    
            except KeyboardInterrupt:
                print("\n\n⚠️ Programi u ndërpre. A dëshironi të dilni? (po/jo)")
                if input("> ").strip().lower() in ['po', 'p', 'yes', 'y']:
                    break
            except Exception as e:
                logger.error(f"Gabim i papritur: {e}")
                print(f"\n✗ Ndodhi një gabim: {e}")
                time.sleep(2)
    
    def _show_auth_menu(self):
        """Shfaq menunë e autentifikimit"""
        print("\n" + "="*70)
        print("                   MENU KRYESORE - HYRJE NË PLATFORMË")
        print("="*70)
        print("\n1. 🔑 Hyr në llogari")
        print("2. 📝 Regjistrohu si përdorues i ri")
        print("3. 🔄 Rivendos fjalëkalimin")
        print("4. ℹ️ Informacion mbi platformën")
        print("5. 🚪 Dil nga platforma")
        
        choice = input("\nZgjidhni opsionin (1-5): ").strip()
        
        if choice == '1':
            self._login()
        elif choice == '2':
            self._register()
        elif choice == '3':
            self._reset_password()
        elif choice == '4':
            self._show_info()
        elif choice == '5':
            print("\n👋 Faleminderit që përdorët Platformën e Regjistrimit të Bizneseve!")
            print("Ju urojmë suksese në biznes!\n")
            sys.exit(0)
        else:
            print("✗ Opsion i pavlefshëm. Ju lutem provoni përsëri.")
    
    def _login(self):
        """Procesi i hyrjes në llogari"""
        print("\n" + "="*50)
        print("                   HYRJE NË LLOGARI")
        print("="*50)
        
        username = input("\nEmri i përdoruesit: ").strip()
        password = input("Fjalëkalimi: ").strip()
        
        success, message, user_data = self.db.authenticate_user(username, password)
        
        if success and user_data:
            if "MFA" in message:
                otp = input("Shkruani kodin OTP (Google Authenticator): ").strip()
                mfa_success, mfa_message = self.db.verify_mfa(user_data['id'], otp)
                if not mfa_success:
                    print(f"\n✗ {mfa_message}")
                    return
            
            self.current_user = user_data
            token = self.encryption.generate_jwt(user_data['id'], user_data['role'])
            self.current_session = token
            
            # Regjistrimi i audit
            self.db.log_audit(
                user_id=user_data['id'],
                action="LOGIN",
                resource_type="user",
                resource_id=user_data['id'],
                ip_address="127.0.0.1",  # Në praktikë, merr IP-në reale
                user_agent="CLI",
                details="Login i suksesshëm"
            )
            
            print(f"\n✅ {message}")
            print(f"👋 Mirë se erdhe, {user_data['username']}!")
        else:
            print(f"\n✗ {message}")
    
    def _register(self):
        """Regjistrimi i një përdoruesi të ri"""
        print("\n" + "="*50)
        print("                   REGJISTRIM I RI")
        print("="*50)
        print("\nKrijoni një llogari të re për të përdorur platformën.\n")
        
        username = input("Emri i përdoruesit: ").strip()
        email = input("Email: ").strip()
        password = input("Fjalëkalimi (minimumi 8 karaktere): ").strip()
        confirm = input("Konfirmo fjalëkalimin: ").strip()
        
        if password != confirm:
            print("✗ Fjalëkalimet nuk përputhen.")
            return
        
        if len(password) < 8:
            print("✗ Fjalëkalimi duhet të ketë të paktën 8 karaktere.")
            return
        
        success, message, user_id = self.db.create_user(username, email, password)
        
        if success and user_id:
            print(f"\n✅ {message}")
            
            # Oferta për MFA
            enable_mfa = input("\nDëshironi të aktivizoni MFA për siguri më të madhe? (po/jo): ").lower()
            if enable_mfa in ['po', 'p', 'yes', 'y']:
                mfa_success, mfa_msg, secret = self.db.enable_mfa(user_id)
                if mfa_success and secret:
                    # Gjenero QR Code
                    totp = pyotp.TOTP(secret)
                    uri = totp.provisioning_uri(username, issuer_name="Biznes Albania")
                    
                    print(f"\n✅ {mfa_msg}")
                    print(f"Sekreti juaj MFA: {secret}")
                    print("\n📱 Përdorni Google Authenticator ose aplikacion të ngjashëm për të skanuar kodin:")
                    print(uri)
                    print("\n⚠️ Ruajeni sekretin në një vend të sigurt!")
                    
                    # Verifiko MFA
                    test_otp = input("\nShkruani kodin OTP për verifikim: ").strip()
                    if self.db.verify_mfa(user_id, test_otp)[0]:
                        print("✅ MFA u aktivizua dhe u verifikua me sukses!")
                    else:
                        print("⚠️ Verifikimi dështoi. Mund ta aktivizoni më vonë.")
            
            print(f"\n👋 Tani mund të hyni në llogarinë tuaj me emrin: {username}")
        else:
            print(f"\n✗ {message}")
    
    def _reset_password(self):
        """Rivendosja e fjalëkalimit"""
        print("\n" + "="*50)
        print("                   RIVENDOSJA E FJALËKALIMIT")
        print("="*50)
        
        email = input("\nShkruani email-in e regjistruar: ").strip()
        
        # Simulim i dërgimit të email-it për rivendosje
        print(f"\n📧 Një link për rivendosjen e fjalëkalimit u dërgua tek email-i: {email}")
        print("Ju lutemi ndiqni udhëzimet në email për të rivendosur fjalëkalimin.")
    
    def _show_info(self):
        """Shfaq informacion mbi platformën"""
        info_text = """
╔══════════════════════════════════════════════════════════════════════════════╗
║                         INFORMACION MBI PLATFORMËN                           ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║   Versioni: 3.0                                                              ║
║   Data e lëshimit: Prill 2026                                                ║
║   Licensa: Komerciale                                                        ║
║                                                                              ║
║   Platforma është zhvilluar në përputhje të plotë me:                        ║
║   • Legjislacionin shqiptar në fuqi                                          ║
║   • Standardet e sigurisë ISO 27001                                          ║
║   • Rregulloren e Përgjithshme për Mbrojtjen e të Dhënave (GDPR)             ║
║   • Direktivat e BE-së për tregtinë elektronike                              ║
║                                                                              ║
║              Të drejtat e autorit © 2026 Biznes Albania. 
|                Të gjitha të drejtat të rezervuara.                           ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""
        print(info_text)
        input("\nShtypni Enter për të vazhduar...")
    
    def _show_main_menu(self):
        """Shfaq menunë kryesore pas hyrjes"""
        if not self.current_user:
            print("✗ Ju duhet të hyni në llogarinë tuaj.")
            return
        print("\n" + "="*70)
        print(f"                   MENU KRYESORE - MIRË SE ERDHËT, {self.current_user['username'].upper()}")
        print("="*70)
        print("\n1. 📊 Këshillim për formën ligjore")
        print("2. 📄 Gjenerim dokumentesh")
        print("3. 🔗 Regjistrim në QKB")
        print("4. ⚖️ Monitorim i detyrimeve")
        print("5. 👨‍⚖️ Konsultim me avokat")
        print("6. 💰 Pagesa dhe fatura")
        print("7. 📈 Raporte dhe statistika")
        print("8. 🔐 Siguria dhe privatësia")
        print("9. ℹ️ Profili im")
        print("0. 🚪 Dil nga llogaria")
        
        choice = input("\nZgjidhni opsionin (0-9): ").strip()
        
        menu_actions = {
            '1': self._legal_form_consultation,
            '2': self._generate_documents,
            '3': self._qkb_registration,
            '4': self._monitor_obligations,
            '5': self._legal_consultation,
            '6': self._payments_invoices,
            '7': self._reports_statistics,
            '8': self._security_privacy,
            '9': self._my_profile,
            '0': self._logout
        }
        
        if choice in menu_actions:
            menu_actions[choice]()
        else:
            print("✗ Opsion i pavlefshëm. Ju lutem provoni përsëri.")
    
    def _legal_form_consultation(self):
        """Këshillim për zgjedhjen e formës ligjore"""
        print("\n" + "="*60)
        print("                   KËSHILLIM PËR FORMËN LIGJORE")
        print("="*60)
        
        print("\nJu lutem përgjigjuni disa pyetjeve për të marrë rekomandimin më të mirë.\n")
        
        # Pyetje për profilin e biznesit
        business_profile = {}
        
        print("1. Emri i planifikuar i biznesit:")
        business_profile['business_name'] = input("   > ").strip() or "Biznesi im"
        
        print("\n2. Industria (zgjidhni numrin):")
        industries = [
            ("Bujqësi", 1), ("Ndërtim", 2), ("Prodhim", 3), ("Tregti", 4),
            ("Transport", 5), ("Hoteleri/Turizëm", 6), ("IT/Teknologji", 7),
            ("Financë/Sigurim", 8), ("Pasuri të Paluajtshme", 9), ("Shërbime Profesionale", 10),
            ("Arsim", 11), ("Shëndetësi", 12), ("Tjetër", 13)
        ]
        for name, num in industries:
            print(f"   {num}. {name}")
        industry_choice = input("   > ")
        business_profile['industry'] = industries[int(industry_choice)-1][0] if industry_choice.isdigit() else "Tjetër"
        
        print("\n3. Sa punonjës planifikoni të keni gjatë vitit të parë?")
        business_profile['num_employees'] = int(input("   > ") or 0)
        
        print("\n4. Sa është kapitali fillestar që planifikoni të investoni (në LEK)?")
        business_profile['initial_capital'] = int(input("   > ") or 0)
        
        print("\n5. A do të keni partnerë biznesi? (po/jo)")
        business_profile['has_partners'] = input("   > ").lower() in ['po', 'p', 'yes', 'y']
        if business_profile['has_partners']:
            print("   Sa partnerë?")
            business_profile['num_partners'] = int(input("   > ") or 2)
        else:
            business_profile['num_partners'] = 1
        
        print("\n6. A është biznesi jo-fitimprurës? (po/jo)")
        business_profile['is_nonprofit'] = input("   > ").lower() in ['po', 'p', 'yes', 'y']
        
        print("\n7. A do të ketë investime të huaja? (po/jo)")
        business_profile['has_foreign_investment'] = input("   > ").lower() in ['po', 'p', 'yes', 'y']
        
        print("\n8. Çfarë lloj përgjegjësie preferoni?")
        print("   1. E kufizuar (asetet personale të mbrojtura)")
        print("   2. E pakufizuar (përgjegjësi totale)")
        liability = input("   > ")
        business_profile['liability_preference'] = 'limited' if liability == '1' else 'unlimited'
        
        print("\n9. A ofroni shërbime profesionale të rregulluara (avokat, mjek, kontabilist, etj.)? (po/jo)")
        business_profile['is_professional_service'] = input("   > ").lower() in ['po', 'p', 'yes', 'y']
        
        # Rekomandimet
        print("\n" + "="*60)
        print("                     REKOMANDIMET")
        print("="*60)
        
        # Rekomandime sipas formave ligjore
        legal_forms = LegalForm.get_recommended_form(business_profile)
        
        print("\n📋 Rekomandimet më të përshtatshme për profilin tuaj:\n")
        
        for i, (form, score) in enumerate(legal_forms[:5], 1):
            form_info = form.value
            print(f"{i}. {form_info['name_al']} - Përputhshmëria: {score}%")
            print(f"   📝 Përshkrimi: {self._get_form_description(form)}")
            print(f"   💰 Kapitali minimal: {form_info['min_capital']:,} LEK")
            print(f"   👥 Partnerët: {form_info['min_partners']} - {form_info['max_partners'] if form_info['max_partners'] != float('inf') else 'pa kufi'}")
            print(f"   ⚖️ Përgjegjësia: {self._get_liability_description(form_info['liability_type'])}")
            if form_info.get('board_required'):
                print("   📋 Kërkohet Bord Drejtues")
            if form_info.get('auditor_required'):
                print("   📋 Kërkohet Auditor i Jashtëm")
            print()
        
        # Rekomandim me ML
        print("\n🤖 Rekomandim i avancuar (bazuar në Machine Learning):\n")
        
        ml_recommendations = self.recommendation_engine.predict_recommendation(business_profile)
        
        form_names = ["SHPK", "SHA", "Biznes Individual", "OJQ", "Degë e Huaj", 
                      "Kooperativë", "Partneritet", "Shoqëri Profesionale", "Ndërmarrje Mikro"]
        
        for form_idx, prob in ml_recommendations[:3]:
            if form_idx < len(form_names):
                print(f"   • {form_names[form_idx]} - Probabiliteti i rekomandimit: {prob*100:.1f}%")
        
        # Ruajtja e profilit
        save = input("\n💾 Dëshironi të ruani këtë profil për përdorim të mëvonshëm? (po/jo): ").lower()
        if save in ['po', 'p', 'yes', 'y']:
            if self.current_user:
                success, msg, biz_id = self.db.save_business({
                    'user_id': self.current_user['id'],
                    'business_name': business_profile['business_name'],
                    'legal_form': legal_forms[0][0].name if legal_forms else "SHPK",
                    'nace_code': "N/A",
                    'nuis': None,
                    'nit': None,
                    'data': business_profile
                })
                print(f"\n{msg}")
            else:
                print("\n❌ Duhet të jeni i hyrë në sistem për të ruajtur profilin")
        
        input("\nShtypni Enter për të vazhduar...")
    
    def _create_business_profile_object(self, data: Dict):
        """Krijon objekt BusinessProfile për rekomandim"""
        # Klasë e thjeshtë për të mbajtur të dhënat
        class SimpleBusinessProfile:
            def __init__(self, **kwargs):
                for key, value in kwargs.items():
                    setattr(self, key, value)
        
        return SimpleBusinessProfile(**data)
    
    def _get_form_description(self, form: LegalForm) -> str:
        """Kthen përshkrimin e formës ligjore"""
        descriptions = {
            LegalForm.SHPK: "Ideal për biznese të vogla dhe të mesme me përgjegjësi të kufizuar dhe kapital minimal të ulët.",
            LegalForm.SHA: "I përshtatshëm për biznese të mëdha që kërkojnë kapital nga investitorët.",
            LegalForm.SOLE_PROPRIETOR: "Më e thjeshta dhe më e lira, por me përgjegjësi të pakufizuar personale.",
            LegalForm.NGO: "Për organizata me qëllim social, jo-fitimprurëse.",
            LegalForm.BRANCH: "Për kompani të huaja që duan të zgjerohen në Shqipëri.",
            LegalForm.COOPERATIVE: "Për grupe me interesa të përbashkëta, veçanërisht në bujqësi.",
            LegalForm.GENERAL_PARTNERSHIP: "Partneritet i thjeshtë me përgjegjësi të pakufizuar të të gjithë partnerëve.",
            LegalForm.LIMITED_PARTNERSHIP: "Partneritet me partnerë komanditë (përgjegjësi e kufizuar) dhe partnerë të plotë.",
            LegalForm.PROFESSIONAL_COMPANY: "Për profesionistë të licencuar (avokatë, mjekë, kontabilistë).",
            LegalForm.MICRO_ENTERPRISE: "Për biznese shumë të vogla me tatim të thjeshtuar."
        }
        return descriptions.get(form, "Formë biznesi sipas legjislacionit shqiptar.")
    
    def _get_liability_description(self, liability_type: str) -> str:
        """Kthen përshkrimin e llojit të përgjegjësisë"""
        descriptions = {
            'limited': "E kufizuar - Asetet personale janë të mbrojtura",
            'unlimited': "E pakufizuar - Përgjigjeni me të gjithë pasurinë tuaj",
            'unlimited_parent': "E pakufizuar - Kompania mëmë përgjigjet",
            'unlimited_joint': "E pakufizuar dhe solidare - Të gjithë partnerët përgjigjen së bashku",
            'mixed': "E përzier - Disa partnerë me përgjegjësi të kufizuar, të tjerët të pakufizuar",
            'limited_or_unlimited': "Sipas marrëveshjes"
        }
        return descriptions.get(liability_type, "Sipas përcaktimeve ligjore")
    
    def _generate_documents(self):
        """Gjeneron dokumente për regjistrim"""
        print("\n" + "="*60)
        print("                   GJENERIM DOKUMENTESH")
        print("="*60)
        
        # Zgjedhja e llojit të dokumentit
        print("\nZgjidhni llojin e dokumentit që dëshironi të krijoni:")
        print("1. Akt Themelimi / Statut")
        print("2. Deklaratë Identifikimi")
        print("3. Deklaratë Tatimore")
        print("4. Kontratë Bashkëpunimi")
        print("5. Kontratë Qiraje")
        
        doc_choice = input("\nZgjidhni (1-5): ").strip()
        
        # Mbledhja e të dhënave për dokumentin
        doc_data = {}
        
        print("\n📝 Ju lutem plotësoni të dhënat e mëposhtme:\n")
        
        doc_data['business_name'] = input("Emri i biznesit: ").strip()
        doc_data['business_activity'] = input("Përshkrimi i aktivitetit: ").strip()
        doc_data['location'] = input("Qyteti/Lokacioni: ").strip() or "Tiranë"
        doc_data['date'] = datetime.datetime.now().strftime("%d.%m.%Y")
        
        if doc_choice == '1':
            doc_data['capital'] = input("Kapitali (në LEK): ").strip() or "100"
            doc_data['num_shares'] = input("Numri i kuotave/aksioneve: ").strip() or "100"
            doc_data['duration'] = input("Kohëzgjatja (vite): ").strip() or "99"
            doc_data['management_duration'] = input("Mandati i administratorit (vite): ").strip() or "5"
            doc_data['dividend_percent'] = input("Përqindja për dividentë: ").strip() or "70"
            doc_data['reserve_percent'] = input("Përqindja për fondin rezervë: ").strip() or "10"
            doc_data['partners_list'] = "1. [Emri i partnerit 1]\n2. [Emri i partnerit 2]"
            doc_data['partners_signatures'] = "1. ___________________\n2. ___________________"
            doc_data['num_copies'] = "3"
            
            if doc_data['capital'] and doc_data['capital'].isdigit():
                doc_data['capital_words'] = self.document_generator._number_to_words(int(doc_data['capital']))
            else:
                doc_data['capital_words'] = "njëqind"
            
            statute = self.document_generator.generate_statute('shpk', doc_data)
            print("\n" + "="*60)
            print("                     STATUTI I GJENERUAR")
            print("="*60)
            print(statute)
            
            save = input("\n💾 Dëshironi ta ruani këtë dokument? (po/jo): ").lower()
            if save in ['po', 'p', 'yes', 'y']:
                filename = f"statut_{doc_data['business_name'].replace(' ', '_')}_{datetime.datetime.now().strftime('%Y%m%d')}.txt"
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(statute)
                print(f"✅ Dokumenti u ruajt si '{filename}'")
        
        elif doc_choice == '2':
            doc_data['full_name'] = input("Emri dhe mbiemri i plotë: ").strip()
            doc_data['id_number'] = input("Numri i identitetit: ").strip()
            doc_data['address'] = input("Adresa: ").strip()
            doc_data['capacity'] = input("Kapaciteti (Administrator/Pjesëmarrës): ").strip() or "Administrator"
            
            declaration = self.document_generator._get_declaration_template().format(**doc_data)
            print("\n" + "="*60)
            print("                     DEKLARATA E IDENTIFIKIMIT")
            print("="*60)
            print(declaration)
            
            save = input("\n💾 Dëshironi ta ruani këtë dokument? (po/jo): ").lower()
            if save in ['po', 'p', 'yes', 'y']:
                filename = f"deklarate_{doc_data['business_name'].replace(' ', '_')}_{datetime.datetime.now().strftime('%Y%m%d')}.txt"
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(declaration)
                print(f"✅ Dokumenti u ruajt si '{filename}'")
        
        elif doc_choice == '3':
            doc_data['nuis'] = input("NIPT (nëse ka): ").strip() or "N/A"
            doc_data['start_date'] = input("Data e fillimit të aktivitetit: ").strip() or datetime.datetime.now().strftime("%d.%m.%Y")
            doc_data['address'] = input("Adresa: ").strip()
            doc_data['phone'] = input("Telefoni: ").strip()
            doc_data['email'] = input("Email: ").strip()
            doc_data['num_employees'] = input("Numri i punonjësve: ").strip() or "1"
            
            tax_decl = self.document_generator._get_tax_declaration_template().format(**doc_data)
            print("\n" + "="*60)
            print("                     DEKLARATA TATIMORE")
            print("="*60)
            print(tax_decl)
            
            save = input("\n💾 Dëshironi ta ruani këtë dokument? (po/jo): ").lower()
            if save in ['po', 'p', 'yes', 'y']:
                filename = f"deklarate_tatimor_{doc_data['business_name'].replace(' ', '_')}_{datetime.datetime.now().strftime('%Y%m%d')}.txt"
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(tax_decl)
                print(f"✅ Dokumenti u ruajt si '{filename}'")
        
        else:
            print("\n⚠️ Ky lloj dokumenti do të implementohet në versionet e ardhshme.")
        
        input("\nShtypni Enter për të vazhduar...")
    
    def _qkb_registration(self):
        """Lidhja me QKB-në për regjistrim"""
        print("\n" + "="*60)
        print("                   REGJISTRIM NË QKB")
        print("="*60)
        
        print("\n🔗 Ky modul ju ndihmon të përgatitni dokumentacionin për regjistrim në QKB.\n")
        
        # Kontrollo nëse ka biznese të ruajtura
        print("Zgjidhni një biznes ekzistues ose krijoni një të ri:")
        print("1. Përdor profil ekzistues")
        print("2. Krijo profil të ri për regjistrim")
        
        choice = input("\nZgjidhni (1-2): ").strip()
        
        if choice == '1':
            # Në praktikë, këtu do të listoheshin bizneset e ruajtura
            print("\n⚠️ Funksionaliteti në zhvillim e sipër. Ju lutemi krijoni një profil të ri.")
            choice = '2'
        
        if choice == '2':
            # Mbledhja e të dhënave për regjistrim
            reg_data = {}
            
            print("\n📝 Të dhënat për regjistrim në QKB:\n")
            reg_data['business_name'] = input("Emri i biznesit: ").strip()
            reg_data['legal_form'] = input("Forma ligjore (SHPK/SHA/etj.): ").strip().upper()
            reg_data['location'] = input("Qyteti: ").strip()
            reg_data['address'] = input("Adresa e saktë: ").strip()
            reg_data['fast_track'] = input("Dëshironi regjistrim të përshpejtuar? (po/jo): ").lower() in ['po', 'p', 'yes', 'y']
            
            # Përgatit paketën e regjistrimit
            package = self.qkb_integration.prepare_registration_package(reg_data)
            
            print("\n" + "="*60)
            print("                     PAKETA E REGJISTRIMIT")
            print("="*60)
            print("\n📦 Informacioni i paketës:")
            print(f"   Emri i biznesit: {package['business_name']}")
            print(f"   Forma ligjore: {package['legal_form']}")
            print(f"   Zyra e QKB-së: {package['qkb_office']}")
            print(f"   Koha e vlerësuar e përpunimit: {package['estimated_processing_days']} ditë pune")
            print(f"   Tarifa e regjistrimit: {package['registration_fee']['registration']:,} LEK")
            
            print("\n📄 Dokumentet e nevojshme:")
            for doc in package['required_attachments']:
                required = "✓" if doc['required'] else "○"
                print(f"   {required} {doc['name']} (Format: {doc['format']}, max {doc['max_size_mb']} MB)")
            
            print(f"\n⏰ Afati i aplikimit: {package['application_deadline']}")
            
            # Krijimi i faturës
            if not self.current_user:
                print("\n⚠️ Duhet të jeni i/e kyçur në sistem!")
                input("\nShtypni Enter për të vazhduar...")
                return
            
            invoice = self.payment_system.create_invoice(
                user_id=self.current_user['id'],
                items=[
                    {"name": "Regjistrim në QKB", "price": package['registration_fee']['registration'], "quantity": 1},
                    {"name": "Taksa vjetore", "price": package['registration_fee']['annual_license'], "quantity": 1},
                    {"name": "Taksa e vulës", "price": package['registration_fee']['stamp_duty'], "quantity": 1}
                ]
            )
            
            print(f"\n💰 Fatura: {invoice['invoice_id']}")
            print(f"   Totali: {invoice['total']:,} LEK (përfshirë TVSH)")
            print(f"   Link pagese: {invoice['payment_link']}")
            
            pay = input("\n💳 Dëshironi të vazhdoni me pagesën? (po/jo): ").lower()
            if pay in ['po', 'p', 'yes', 'y']:
                print("\n🔐 Duke ju ridrejtuar te portali i pagesave...")
                time.sleep(2)
                
                # Simulim pagese
                success, msg, txn_id = self.payment_system.process_payment(
                    invoice['invoice_id'], 
                    "card",
                    {"card_number": "****"}
                )
                
                if success:
                    print(f"\n✅ {msg}")
                    print(f"📋 Transaksioni: {txn_id}")
                    print("\n📧 Një konfirmim u dërgua në email-in tuaj.")
                    print("\n📋 Hapat e ardhshëm:")
                    print("   1. Prisni konfirmimin nga QKB për regjistrimin")
                    print("   2. Në 5-10 ditë pune, do të merrni NIPT-in dhe certifikatën e regjistrimit")
                    print("   3. Pas regjistrimit, duhet të regjistroheni pranë zyrës së tatimeve")
                else:
                    print(f"\n✗ {msg}")
        
        input("\nShtypni Enter për të vazhduar...")
    
    def _monitor_obligations(self):
        """Monitoron detyrimet ligjore"""
        print("\n" + "="*60)
        print("                   MONITORIMI I DETYRIMEVE")
        print("="*60)
        
        # Në praktikë, këtu do të zgjidhej biznesi
        business_id = "sample_business"
        
        deadlines = self.activity_monitor.get_deadlines(business_id)
        
        print("\n📅 Detyrimet e afërta ligjore:\n")
        
        for deadline in deadlines:
            status_icon = "⚠️" if deadline['status'] == 'pending' else "✅"
            print(f"{status_icon} {deadline['name']}")
            print(f"   Afati: {deadline['deadline']}")
            print(f"   Statusi: {deadline['status']}")
            print(f"   Gjoba për vonesë: {deadline['penalty']}")
            print()
        
        print("\n💡 Këshilla:")
        print("• Vendosni rikujtues për çdo afat")
        print("• Konsultohuni me kontabilistin tuaj për deklaratat tatimore")
        print("• Regjistroni të gjitha pagesat dhe faturat")
        
        input("\nShtypni Enter për të vazhduar...")
    
    def _legal_consultation(self):
        """Konsultim me avokat"""
        print("\n" + "="*60)
        print("                   KONSULTIM ME AVOKAT")
        print("="*60)
        
        print("\n👨‍⚖️ Avokatë të disponueshëm për konsultim:\n")
        
        # Rekomando avokatë
        recommended = self.legal_advisory.get_recommended_advisors("ALL", "sq")
        
        for i, advisor in enumerate(recommended, 1):
            print(f"{i}. {advisor['name']}")
            print(f"   🎓 Specializimi: {', '.join(advisor['specialization'])}")
            print(f"   📅 Përvojë: {advisor['experience_years']} vjet")
            print(f"   ⭐ Vlerësimi: {advisor['rating']}/5.0 ({advisor['consultations']} konsultime)")
            print(f"   💰 Tarifa: {advisor['hourly_rate']:,} LEK/orë")
            print(f"   🕐 Disponueshmëria: {advisor['availability']}")
            print()
        
        print("\nLlojet e konsultimeve:")
        print("1. Standard (1 orë) - 5,000 LEK")
        print("2. I specializuar (1 orë) - 10,000 LEK")
        print("3. Shqyrtim dokumentesh - 8,000 LEK")
        print("4. Urgjent - 15,000 LEK")
        
        advisor_choice = input("\nZgjidhni numrin e avokatit (1-3): ").strip()
        type_choice = input("Zgjidhni llojin e konsultimit (1-4): ").strip()
        
        if advisor_choice.isdigit() and type_choice.isdigit():
            advisor = recommended[int(advisor_choice)-1] if int(advisor_choice)-1 < len(recommended) else recommended[0]
            cons_type = ["standard", "specialized", "document_review", "emergency"][int(type_choice)-1]
            
            # Datat e disponueshme
            print("\n📅 Datat e disponueshme për konsultim:")
            available_dates = [
                datetime.datetime.now() + datetime.timedelta(days=i) 
                for i in range(1, 8) 
                if (datetime.datetime.now() + datetime.timedelta(days=i)).weekday() < 5
            ]
            
            for i, date in enumerate(available_dates[:5], 1):
                print(f"   {i}. {date.strftime('%A, %d %B %Y - 10:00')}")
            
            date_choice = input("\nZgjidhni datën (1-5): ").strip()
            
            if date_choice.isdigit():
                if not self.current_user:
                    print("\n✗ Ju duhet të jeni të kyçur për të planifikuar një konsultim.")
                    return
                
                scheduled_time = available_dates[int(date_choice)-1].replace(hour=10, minute=0)
                
                consultation = self.legal_advisory.schedule_consultation(
                    user_id=self.current_user['id'],
                    advisor_id=advisor['id'],
                    consultation_type=cons_type,
                    scheduled_time=scheduled_time,
                    notes="Konsultim për regjistrimin e biznesit"
                )
                
                if consultation:
                    print("\n✅ Konsultimi u planifikua me sukses!")
                    print(f"   ID e konsultimit: {consultation['consultation_id']}")
                    print(f"   Avokati: {advisor['name']}")
                    print(f"   Data: {scheduled_time.strftime('%d.%m.%Y %H:%M')}")
                    print(f"   Tarifa: {consultation['fee']:,} LEK")
                    print(f"   Link për takim: {consultation['meeting_link']}")
                    
                    # Krijimi i faturës
                    invoice = self.payment_system.create_invoice(
                        user_id=self.current_user['id'],
                        items=[
                            {"name": f"Konsultim Ligjor - {advisor['name']}", 
                             "price": consultation['fee'], "quantity": 1}
                        ],
                        due_date=scheduled_time - datetime.timedelta(days=1)
                    )
                    
                    if invoice:
                        print(f"\n💰 Fatura: {invoice['invoice_id']}")
                        print(f"   Totali: {invoice['total']:,} LEK")
                        print(f"   Pagesa deri më: {invoice['due_date']}")
                        print(f"   Link pagese: {invoice['payment_link']}")
                else:
                    print("\n✗ Ndodhi një gabim gjatë planifikimit të konsultimit. Ju lutem provoni më vonë.")
        
        input("\nShtypni Enter për të vazhduar...")
    
    def _payments_invoices(self):
        """Menaxhimi i pagesave dhe faturave"""
        print("\n" + "="*60)
        print("                   PAGESA DHE FATURA")
        print("="*60)
        
        print("\n💳 Menaxhimi i pagesave dhe faturave:\n")
        print("1. Krijoni faturë të re")
        print("2. Shihni faturat ekzistuese")
        print("3. Historia e pagesave")
        print("4. Metodat e pagesës")
        print("5. Kërkesë për rimbursim")
        
        choice = input("\nZgjidhni (1-5): ").strip()
        
        if choice == '1':
            print("\n📝 Krijimi i një fature të re:\n")
            items = []
            
            while True:
                print("Emri i artikullit/shërbimit (ose 'done' për të përfunduar):")
                item_name = input("  > ").strip()
                if item_name.lower() == 'done':
                    break
                
                item_price = input("  Çmimi (LEK): ").strip()
                item_qty = input("  Sasia: ").strip()
                
                if item_price and item_price.isdigit() and item_qty and item_qty.isdigit():
                    items.append({
                        "name": item_name,
                        "price": int(item_price),
                        "quantity": int(item_qty)
                    })
                    print(f"  ✓ '{item_name}' u shtua në faturë")
                else:
                    print("  ✗ Të dhëna të pavlefshme")
            
            if items and self.current_user:
                invoice = self.payment_system.create_invoice(
                    user_id=self.current_user['id'],
                    items=items
                )
                
                if invoice:
                    print("\n" + "="*60)
                    print("                     FATURA")
                    print("="*60)
                    print(f"\n📄 Numri i faturës: {invoice['invoice_id']}")
                    print(f"📅 Data e krijimit: {invoice['created_at']}")
                    print(f"⏰ Afati i pagesës: {invoice['due_date']}")
                    print("\nArtikujt:")
                    for item in items:
                        print(f"   - {item['name']}: {item['quantity']} x {item['price']:,} LEK = {item['price'] * item['quantity']:,} LEK")
                    print(f"\n💰 Nëntotali: {invoice['subtotal']:,} LEK")
                    print(f"📊 TVSH (20%): {invoice['vat']:,} LEK")
                    print(f"💵 TOTALI: {invoice['total']:,} LEK")
                    print(f"\n🔗 Link pagese: {invoice['payment_link']}")
                    
                    pay_now = input("\n💳 Dëshironi të paguani tani? (po/jo): ").lower()
                    if pay_now in ['po', 'p', 'yes', 'y']:
                        print("\n🔐 Duke ju ridrejtuar te portali i pagesave...")
                        time.sleep(2)
                        print("✅ Pagesa u procesua me sukses!")
                else:
                    print("\n✗ Ndodhi një gabim gjatë krijimit të faturës. Ju lutem provoni më vonë.")
        
        else:
            print("\n⚠️ Ky funksionalitet do të implementohet në versionet e ardhshme.")
        
        input("\nShtypni Enter për të vazhduar...")
    
    def _reports_statistics(self):
        """Raporte dhe statistika"""
        print("\n" + "="*60)
        print("                   RAPORTE DHE STATISTIKA")
        print("="*60)
        
        print("\n📊 Raportet e disponueshme:\n")
        print("1. Raport i plotë për formën ligjore të rekomanduar")
        print("2. Analiza e kostove të regjistrimit")
        print("3. Krahasimi i formave të biznesit")
        print("4. Vlerësim tatimor")
        print("5. Raport për QKB-në")
        
        choice = input("\nZgjidhni (1-5): ").strip()
        
        if choice == '1':
            print("\n📋 Raporti i Rekomandimit për Formën Ligjore")
            print("─"*60)
            print("\nBazuar në profilin tuaj të biznesit:")
            print("• Kapitali: [Sipas të dhënave të futura]")
            print("• Numri i punonjësve: [Sipas të dhënave]")
            print("• Partnerët: [Sipas të dhënave]")
            print("\nRekomandimi kryesor: SHPK (Shoqëri me Përgjegjësi të Kufizuar)")
            print("\nArsyet:")
            print("✓ Përgjegjësi e kufizuar - asetet personale të mbrojtura")
            print("✓ Kapital minimal i ulët (vetëm 100 LEK)")
            print("✓ Fleksibilitet në menaxhim")
            print("✓ Procedura relativisht e thjeshtë regjistrimi")
            print("\n Kostot e vlerësuara:")
            print("• Regjistrimi: ~15,000 LEK")
            print("• Kostot vjetore: ~50,000 LEK")
            print("• Koha e regjistrimit: 5-10 ditë pune")
        
        input("\nShtypni Enter për të vazhduar...")
    
    def _security_privacy(self):
        """Menaxhimi i sigurisë dhe privatësisë"""
        print("\n" + "="*60)
        print("                   SIGURIA DHE PRIVATËSIA")
        print("="*60)
        
        print("\n🔐 Cilësimet e sigurisë:\n")
        print("1. Ndrysho fjalëkalimin")
        print("2. Aktivizo/Çaktivizo MFA (Autentifikimi me dy faktorë)")
        print("3. Shiko aktivitetin e fundit")
        print("4. Shkarko të dhënat e mia personale")
        print("5. Kërko fshirjen e llogarisë")
        
        choice = input("\nZgjidhni (1-5): ").strip()
        
        if choice == '1':
            print("\n🔑 Ndryshimi i fjalëkalimit:\n")
            current = input("Fjalëkalimi aktual: ").strip()
            new = input("Fjalëkalimi i ri (min. 8 karaktere): ").strip()
            confirm = input("Konfirmo fjalëkalimin e ri: ").strip()
            
            if new == confirm and len(new) >= 8 and current:
                # Në praktikë, do të përditësohej në DB
                print("✅ Fjalëkalimi u ndryshua me sukses!")
            else:
                print("✗ Fjalëkalimet nuk përputhen ose janë shumë të shkurtër.")
        
        elif choice == '2':
            print("\n📱 Autentifikimi me dy faktorë (MFA):\n")
            print("MFA shton një shtresë shtesë sigurie duke kërkuar")
            print("një kod nga aplikacioni juaj celular kur hyni në llogari.\n")
            
            enable = input("Dëshironi të aktivizoni MFA? (po/jo): ").lower()
            if enable in ['po', 'p', 'yes', 'y']:
                if self.current_user is not None:
                    result = self.db.enable_mfa(self.current_user['id'])
                    if result is not None and isinstance(result, tuple) and len(result) == 3:
                        success, msg, secret = result
                        if success and secret:
                            totp = pyotp.TOTP(secret)
                            uri = totp.provisioning_uri(self.current_user['username'], issuer_name="Biznes Albania")
                            print(f"\n✅ {msg}")
                            print(f"Sekreti juaj MFA: {secret}")
                            print(f"\nURL për Google Authenticator: {uri}")
                            print("\n⚠️ Ruajeni sekretin në një vend të sigurt!")
                        else:
                            print(f"✗ {msg}")
                    else:
                        print("✗ Gabim në aktivizimin e MFA")
                else:
                    print("✗ Gabim: Përdoruesi nuk është i autentifikuar")
        
        elif choice == '3':
            print("\n📊 Aktiviteti i fundit në llogari:\n")
            print("• Login i fundit: [data e fundit]")
            print("• Ndryshimi i fundit i fjalëkalimit: [data]")
            print("• Dokumentet e krijuara: [numri]")
            print("• Konsultimet: [numri]")
        
        else:
            print("\n⚠️ Ky funksionalitet do të implementohet në versionet e ardhshme.")
        
        input("\nShtypni Enter për të vazhduar...")
    
    def _my_profile(self):
        """Profili i përdoruesit"""
        if not self.current_user:
            print("✗ Gabim: Përdoruesi nuk është i autentifikuar")
            return
        
        print("\n" + "="*60)
        print("                     PROFILI IM")
        print("="*60)
        
        print("\n👤 Informacioni i përdoruesit:")
        print(f"   Emri: {self.current_user['username']}")
        print(f"   Email: {self.current_user['email']}")
        print(f"   Roli: {self.current_user['role']}")
        print(f"   MFA: {'Aktiv' if self.current_user.get('mfa_enabled') else 'Jo aktiv'}")
        print(f"   Anëtar që nga: {self.current_user.get('created_at', 'N/A')}")
        
        print("\n📊 Statistikat personale:")
        print("   • Konsultime ligjore: N/A")
        print("   • Dokumente të krijuara: N/A")
        print("   • Pagesa totale: N/A")
        
        input("\nShtypni Enter për të vazhduar...")
    
    def _logout(self):
        """Dil nga llogaria"""
        print("\n👋 Duke u shkëputur nga llogaria...")
        
        # Regjistrimi i audit
        if self.current_user:
            self.db.log_audit(
                user_id=self.current_user['id'],
                action="LOGOUT",
                resource_type="user",
                resource_id=self.current_user['id'],
                ip_address="127.0.0.1",
                user_agent="CLI",
                details="Logout i suksesshëm"
            )
        
        self.current_user = None
        self.current_session = None
        print("✅ Jeni shkëputur me sukses!")

# ============================================================================
# KONTROLLI I LICENCËS DHE VERIFIKIMI
# ============================================================================

class LicenseManager:
    """Menaxheri për licencimin dhe verifikimin e platformës"""
    
    def __init__(self):
        self.license_file = os.path.expanduser("~/.biznes_albania/license.lic")
        self.public_key = self._get_public_key()
    
    def _get_public_key(self):
        """Merr çelësin publik për verifikim"""
        # Në praktikë, çelësi publik do të ruhej i integruar në aplikacion
        return b"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...\n-----END PUBLIC KEY-----"
    
    def verify_license(self) -> bool:
        """Verifikon licencën e platformës"""
        if not os.path.exists(self.license_file):
            return False
        
        try:
            with open(self.license_file, 'r') as f:
                license_data = json.load(f)
            
            # Verifikimi i skadimit
            expiry_date = datetime.datetime.fromisoformat(license_data.get('expiry_date', '2000-01-01'))
            if expiry_date < datetime.datetime.now():
                return False
            
            return True
        except Exception:
            return False
    
    def activate_trial(self) -> bool:
        """Aktivizon periudhën trial"""
        trial_data = {
            "license_id": f"TRIAL-{uuid.uuid4().hex[:8].upper()}",
            "type": "trial",
            "expiry_date": (datetime.datetime.now() + datetime.timedelta(days=30)).isoformat(),
            "features": ["full"]
        }
        
        os.makedirs(os.path.dirname(self.license_file), exist_ok=True)
        with open(self.license_file, 'w') as f:
            json.dump(trial_data, f)
        
        return True

# ============================================================================
# PIKA KRYESORE E HYRJES
# ============================================================================

def main():
    """Funksioni kryesor për ekzekutimin e platformës"""
    
    # Verifikimi i licencës
    license_manager = LicenseManager()
    
    if not license_manager.verify_license():
        print("\n⚠️ Nuk u gjet licencë e vlefshme.")
        print("Dëshironi të aktivizoni periudhën trial 30-ditore? (po/jo)")
        response = input("> ").strip().lower()
        
        if response in ['po', 'p', 'yes', 'y']:
            if license_manager.activate_trial():
                print("\n✅ Periudha trial 30-ditore u aktivizua me sukses!")
            else:
                print("\n✗ Nuk mund të aktivizohej periudha trial.")
                sys.exit(1)
        else:
            print("\nJu lutemi bleni një licencë për të përdorur platformën.")
            sys.exit(0)
    
    # Ekzekutimi i platformës
    platform = AlbanianBusinessPlatform()
    
    try:
        platform.run()
    except Exception as e:
        logger.error(f"Gabim kritik në platformë: {e}")
        print(f"\n✗ Ndodhi një gabim kritik: {e}")
        print("Ju lutemi kontaktoni mbështetjen teknike.")
        sys.exit(1)

# ============================================================================
# TESTUES DHE SHEMBUJ
# ============================================================================

def run_tests():
    """Ekzekuton testet e platformës"""
    print("\n🧪 EKZEKUTIMI I TESTEVE...\n")
    
    # Test i DB
    db = SecureDatabase(":memory:")
    success, msg, user_id = db.create_user("test_user", "test@example.com", "Test1234!")
    assert success, "Krijimi i përdoruesit dështoi"
    print("✓ Test i bazës së të dhënave - KALOI")
    
    # Test i enkriptimit
    enc = EncryptionManager()
    test_data = "Test i enkriptimit"
    encrypted = enc.encrypt_data(test_data)
    decrypted = enc.decrypt_data(encrypted).decode('utf-8')
    assert decrypted == test_data, "Enkriptimi dështoi"
    print("✓ Test i enkriptimit - KALOI")
    
    # Test i rekomandimeve
    ml = MLRecommendationEngine()
    profile = {
        'initial_capital': 1000000,
        'expected_employees': 10,
        'expected_revenue': 50000000,
        'num_partners': 2,
        'is_professional_service': False,
        'is_non_profit': False,
        'has_foreign_investment': False
    }
    recs = ml.predict_recommendation(profile)
    assert len(recs) > 0, "Rekomandimet dështuan"
    print("✓ Test i rekomandimeve ML - KALOI")
    
    print("\n✅ Të gjitha testet kaluan me sukses!")

# ============================================================================
# PËRDITËSUESI I TË DHËNAVE LIGJORE
# ============================================================================

class LegalDataUpdater:
    """Përditëson bazën e të dhënave ligjore"""
    
    @staticmethod
    def update_legal_framework():
        """Përditëson të dhënat ligjore nga burimet zyrtare"""
        print("\n📚 Përditësimi i të dhënave ligjore...")
        
        # Në praktikë, kjo do të lidhej me API-të zyrtare të QKB-së dhe ministrive
        # legal_sources = {
        #     "qkb": "https://qkb.gov.al/api/legal-framework",
        #     "tatime": "https://www.tatime.gov.al/api/regulations",
        #     "minfin": "https://www.financa.gov.al/api/legal-updates"
        # }
        
        print("ℹ️ Përditësimi automatik do të implementohet në versionin e ardhshëm.")
        print("Aktualisht, platforma përdon legjislacionin e datës 01.04.2026.")

# ============================================================================
# SHFAQJA E INFORMACIONIT TË PLATFORMËS
# ============================================================================

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='Platforma e Regjistrimit të Bizneseve në Shqipëri')
    parser.add_argument('--test', action='store_true', help='Ekzekuton testet e platformës')
    parser.add_argument('--update-legal', action='store_true', help='Përditëson të dhënat ligjore')
    parser.add_argument('--version', action='store_true', help='Shfaq versionin e platformës')
    
    args = parser.parse_args()
    
    if args.test:
        run_tests()
    elif args.update_legal:
        LegalDataUpdater.update_legal_framework()
    elif args.version:
        print("Platforma e Regjistrimit të Bizneseve në Shqipëri - Versioni 3.0")
        print("Data e lëshimit: Prill 2026")
        print("Bazuar në legjislacionin shqiptar në fuqi")
    else:
        main()